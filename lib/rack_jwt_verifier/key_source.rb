# frozen_string_literal: true

require "digest"
require "json"
require "jwt"
require "logger"
require "net/http"
require "openssl"
require "uri"
require_relative "errors"
require_relative "version"

module RackJwtVerifier
  # Where the verification key material comes from.
  #
  # Every source answers #jwks? and #refresh!. A single-key source (Static,
  # RemotePem) also answers #verification_key; a JWKS source answers
  # #jwks_loader, in the shape ruby-jwt's :jwks decode option expects.
  module KeySource
    # Turns PEM text into an OpenSSL public key. Accepts a bare public key
    # (RSA, EC, Ed25519, ...) or an X.509 certificate, which is what many SSO
    # providers serve at their ".pem" endpoints. An OpenSSL::PKey passes through.
    def self.parse_public_key(pem)
      return pem if pem.is_a?(OpenSSL::PKey::PKey)

      text = pem.to_s
      if text.include?("-----BEGIN CERTIFICATE-----")
        OpenSSL::X509::Certificate.new(text).public_key
      else
        OpenSSL::PKey.read(text)
      end
    end

    # A key handed over directly: a PEM string, a certificate PEM, or an
    # OpenSSL::PKey. Nothing to fetch, cache or refresh.
    class Static
      attr_reader :verification_key

      def initialize(key)
        @verification_key = KeySource.parse_public_key(key)
      rescue OpenSSL::PKey::PKeyError, OpenSSL::X509::CertificateError => e
        raise ConfigurationError, "public_key is not a valid PEM public key or certificate: #{e.message}"
      end

      def jwks?
        false
      end

      def refresh!
        false
      end
    end

    # An HMAC secret shared with the issuer (jwt_auth_client's mode). Nothing
    # to fetch or rotate: a secret has no kid, so rotation means redeploying
    # both sides. The RFC 7518 minimum length is enforced by the Verifier,
    # which knows the algorithm list.
    class Secret
      attr_reader :verification_key

      # @param secret [String, Hash] the secret itself, or { env: "VAR_NAME" }
      #   to read it from the environment at boot.
      def initialize(secret)
        @verification_key = resolve(secret)
      end

      def jwks?
        false
      end

      def refresh!
        false
      end

      private

      def resolve(secret)
        value =
          case secret
          when Hash
            name = secret[:env] || secret["env"]
            raise ConfigurationError, "shared_secret: { env: ... } needs the variable name" if name.to_s.empty?

            ENV.fetch(name.to_s) { raise ConfigurationError, "shared_secret: environment variable #{name} is not set" }
          when String
            secret
          else
            raise ConfigurationError, "shared_secret must be a String or { env: \"VAR_NAME\" } (got #{secret.class})"
          end

        raise ConfigurationError, "shared_secret must not be empty" if value.empty?

        value
      end
    end

    # A key set that lives in this process: a JWKS document, a JWT::JWK::Set, a
    # list of public keys, or a callable returning any of those. For a service
    # that already holds the keys, such as an authorization server guarding its
    # own API, and must not fetch them over HTTP from itself.
    #
    # A static set is parsed once, at boot, and never changes. A callable is
    # asked on every verification and nothing is remembered between calls: how
    # fresh the keys are is up to the callable.
    class InProcessJwks
      # @param source [#call, Hash, JWT::JWK::Set, Array<String, OpenSSL::PKey::PKey>]
      # @raise [ConfigurationError] if the source does not yield a usable set now.
      def initialize(source)
        if source.respond_to?(:call)
          @callable = source
          # `-> { jwks }` is a natural way to write a callable that has no use
          # for the signals, so the options are only passed if they are wanted.
          @takes_options = (source.respond_to?(:arity) ? source : source.method(:call)).arity != 0
          call_source({})
        else
          @set = snapshot(build_set(source))
        end
      rescue KeyFetchError => e
        raise ConfigurationError, "#{e.message}#{": #{e.cause.message}" if e.cause}"
      end

      def jwks?
        true
      end

      # In the shape ruby-jwt's :jwks decode option expects. ruby-jwt calls it
      # with { kid: }, and again with { kid:, kid_not_found: true, invalidate:
      # true } when the set it got has no such kid.
      def jwks_loader
        ->(options) { @set || call_source(options) }
      end

      # Tells a callable to drop whatever it caches, with the signal ruby-jwt
      # sends for an unknown kid. A static set has nothing to refresh.
      # @return [Boolean] whether retrying could make a difference.
      def refresh!
        return false if @set

        call_source({ invalidate: true })
        true
      end

      private

      # KeyFetchError, not a token error, for anything that goes wrong here: no
      # key set is this service's problem, never the client's. The message goes
      # into response bodies, so it names the exception but does not quote it.
      def call_source(options)
        begin
          result = @takes_options ? @callable.call(options) : @callable.call
        rescue StandardError => e
          raise KeyFetchError, "jwks: the callable raised #{e.class}"
        end
        build_set(result)
      end

      def build_set(source)
        set =
          case source
          when JWT::JWK::Set then source
          when Hash then parse_document(source)
          when Array then JWT::JWK::Set.new(source.map { |key| jwk_from_key(key) })
          else
            raise KeyFetchError, "jwks: must be a JWKS Hash, a JWT::JWK::Set, an Array of PEM strings or " \
                                 "OpenSSL::PKey objects, or a callable returning one of those (got #{source.class})"
          end
        raise KeyFetchError, "jwks: contains no keys" if set.none?

        # Not just useless next to public-key algorithms: ruby-jwt 2.x crashes
        # on an RS256 token whose kid names a symmetric key.
        raise KeyFetchError, "jwks: must hold public keys only, not symmetric (oct) ones" if symmetric_key_in?(set)

        set
      rescue KeyFetchError
        raise
      rescue StandardError
        raise KeyFetchError, "jwks: is not a usable key set"
      end

      # ruby-jwt makes up a kid for a JWK that has none, so a missing kid only
      # shows before parsing. Harmless for a single key; with several, tokens
      # could never be matched to the right one.
      def parse_document(document)
        keys = Array(document["keys"] || document[:keys])
        if keys.size > 1 && keys.any? { |key| (key["kid"] || key[:kid]).to_s.empty? }
          raise KeyFetchError, "jwks: every key needs a kid when there is more than one"
        end

        JWT::JWK::Set.new(keys)
      end

      # A bare key gets its RFC 7638 thumbprint as kid, whatever kid generator
      # ruby-jwt is globally configured with. Only the public half is kept.
      def jwk_from_key(key)
        unless key.is_a?(String) || key.is_a?(OpenSSL::PKey::PKey)
          raise KeyFetchError, "jwks: an Array must hold PEM strings or OpenSSL::PKey objects (got #{key.class}); " \
                               "wrap JWK hashes in a JWKS document: { keys: [...] }"
        end

        public_key = OpenSSL::PKey.read(KeySource.parse_public_key(key).public_to_der)
        JWT::JWK.new(public_key, kid: JWT::JWK::Thumbprint.new(JWT::JWK.new(public_key)).generate)
      end

      # A private, frozen copy, so nothing the caller does to its own Hash or
      # Set afterwards changes which keys are accepted. Exporting leaves any
      # private halves behind.
      def snapshot(set)
        copy = JWT::JWK::Set.new(set.export)
        copy.keys.freeze
        copy.freeze
      end

      def symmetric_key_in?(set)
        set.any? { |jwk| jwk[:kty] == "oct" }
      end
    end

    # Shared machinery for key material fetched over HTTPS: caching, strict
    # timeouts, a size cap, single-flight fetching within the process, and a
    # rate-limited refresh for key rotation. Subclasses say how to parse the
    # body and which cache namespace to use.
    class Remote
      # Timeout (seconds) applied separately to opening the connection and to
      # reading the response. Kept short so a slow endpoint cannot pin every
      # request thread on a cache miss.
      DEFAULT_HTTP_TIMEOUT = 5
      # Largest response body (bytes) we are willing to read. A PEM key is well
      # under 1 KB and a JWKS with a handful of keys a few KB.
      MAX_RESPONSE_BYTES = 64 * 1024
      # How long (seconds) fetched material is served from the cache.
      DEFAULT_CACHE_TTL = 300
      # Minimum gap (seconds) between two rotation-triggered refetches, so a
      # flood of tokens with bad signatures or unknown kids cannot turn into a
      # flood of requests to the provider.
      DEFAULT_REFETCH_INTERVAL = 60

      attr_reader :url, :cache_key

      def initialize(url:, cache:, cache_ttl: DEFAULT_CACHE_TTL, http_timeout: DEFAULT_HTTP_TIMEOUT,
                     refetch_interval: DEFAULT_REFETCH_INTERVAL, allow_insecure_http: false, logger: nil)
        @url = url.to_s
        @uri = parse_url(@url, allow_insecure_http: allow_insecure_http)
        @cache = cache
        @logger = logger || Logger.new(IO::NULL)
        @cache_ttl = cache_ttl
        @http_timeout = http_timeout
        @refetch_interval = refetch_interval
        # Scoped to the URL so two verifiers sharing one cache store (two SSO
        # providers behind one Redis) never read each other's key.
        @cache_key = "#{cache_key_prefix}:#{Digest::SHA256.hexdigest(@url)[0, 16]}"

        @fetch_lock = Mutex.new # single-flight: one network fetch per process on a cold cache
        @state_lock = Mutex.new # guards @parsed and @last_refetch_at
        @parsed = nil           # [body, parsed material] of the last body parsed
        @last_refetch_at = nil  # monotonic clock
      end

      # Refetches the material unless a refresh happened less than
      # refetch_interval seconds ago. Returns true if it actually refetched.
      def refresh!
        @state_lock.synchronize do
          now = monotonic_now
          return false if @last_refetch_at && now - @last_refetch_at < @refetch_interval

          @last_refetch_at = now
        end
        fetch_and_store
        true
      end

      private

      # Parsed material, from the cache or (on a miss) the network.
      def material
        body = cache_read || fetch_once
        parsed_for(body)
      end

      # Only one thread per process performs the fetch on a cold cache; the
      # others wait for it and then find the body in the cache.
      def fetch_once
        @fetch_lock.synchronize do
          cache_read || fetch_and_store
        end
      end

      def fetch_and_store
        body = fetch_body
        # Parse *before* caching so a 200 that is not key material (an HTML
        # maintenance page, say) is never stored and served for the TTL.
        parse!(body)
        cache_write(body)
        body
      end

      # A broken cache store (Redis down, say) must not take authentication
      # down with it: treat a failed read as a miss and a failed write as a
      # no-op, and say so in the log. Fetches then fall back to one per
      # request per process until the store recovers.
      def cache_read
        @cache.read(cache_key)
      rescue StandardError => e
        @logger.warn do
          "rack_jwt_verifier: cache read failed (#{e.class}: #{e.message}); fetching key material directly"
        end
        nil
      end

      def cache_write(body)
        @cache.write(cache_key, body, expires_in: @cache_ttl)
      rescue StandardError => e
        @logger.warn do
          "rack_jwt_verifier: cache write failed (#{e.class}: #{e.message}); key material will be refetched"
        end
        nil
      end

      # Parsing is not free (and JWKS parsing less so), so the result for a
      # given body is memoised until the body changes.
      def parsed_for(body)
        @state_lock.synchronize do
          @parsed = [body, parse!(body)] unless @parsed && @parsed[0] == body
          @parsed[1]
        end
      end

      def parse!(body)
        parse(body)
      rescue KeyFetchError
        raise
      rescue StandardError => e
        raise KeyFetchError, "Error processing public key: #{e.message}"
      end

      # The material must travel over TLS: an attacker who can tamper with a
      # plaintext fetch can substitute their own key and mint arbitrary tokens.
      def parse_url(url, allow_insecure_http:)
        uri = URI.parse(url)
        return uri if uri.is_a?(URI::HTTPS)
        return uri if uri.is_a?(URI::HTTP) && allow_insecure_http

        raise ConfigurationError,
              "#{url_option_name} must be an https:// URL (got #{url.inspect}). " \
              "Pass allow_insecure_http: true to permit http:// in development."
      rescue URI::InvalidURIError
        raise ConfigurationError, "#{url_option_name} is not a valid URL: #{url.inspect}"
      end

      # Performs the HTTP GET with strict timeouts and a size cap. The body is
      # streamed so an oversized response is abandoned early rather than
      # buffered in full. Redirects are deliberately not followed: a 3xx to
      # an http:// or third-party host would defeat the https:// requirement.
      def fetch_body
        uri = @uri
        body = +""

        Net::HTTP.start(uri.host, uri.port,
                        use_ssl: uri.scheme == "https",
                        open_timeout: @http_timeout,
                        read_timeout: @http_timeout,
                        write_timeout: @http_timeout) do |http|
          request = Net::HTTP::Get.new(uri)
          request["User-Agent"] = "rack_jwt_verifier/#{VERSION}"
          request["Accept"] = accept_header

          http.request(request) do |response|
            unless response.is_a?(Net::HTTPSuccess)
              raise KeyFetchError, "Failed to fetch public key from #{@url}: #{response.code}"
            end

            response.read_body do |chunk|
              body << chunk
              if body.bytesize > MAX_RESPONSE_BYTES
                raise KeyFetchError, "Public key response from #{@url} exceeds #{MAX_RESPONSE_BYTES} bytes"
              end
            end
          end
        end

        body
      rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout
        raise KeyFetchError, "Timed out fetching public key from #{@url} after #{@http_timeout}s"
      rescue KeyFetchError
        raise
      rescue StandardError => e
        raise KeyFetchError, "Error fetching public key from #{@url}: #{e.message}"
      end

      def monotonic_now
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end

    # A single PEM public key (or X.509 certificate) served at a URL.
    class RemotePem < Remote
      CACHE_KEY_PREFIX = "rack_jwt_verifier:public_key"

      def verification_key
        material
      end

      def jwks?
        false
      end

      private

      def cache_key_prefix
        CACHE_KEY_PREFIX
      end

      def url_option_name
        "public_key_url"
      end

      def accept_header
        "application/x-pem-file, text/plain, */*"
      end

      def parse(body)
        KeySource.parse_public_key(body)
      end
    end

    # A JSON Web Key Set served at a URL (typically /.well-known/jwks.json).
    class RemoteJwks < Remote
      CACHE_KEY_PREFIX = "rack_jwt_verifier:jwks"

      def jwks?
        true
      end

      # ruby-jwt calls the loader once, and again with kid_not_found: true when
      # the token's kid is absent from the set it got — the rotation signal for
      # JWKS. Refresh (rate-limited) on that signal, then hand back the set.
      def jwks_loader
        lambda do |options|
          refresh! if options[:kid_not_found] || options[:invalidate]
          material
        end
      end

      private

      def cache_key_prefix
        CACHE_KEY_PREFIX
      end

      def url_option_name
        "jwks_url"
      end

      def accept_header
        "application/jwk-set+json, application/json, */*"
      end

      def parse(body)
        set = JWT::JWK::Set.new(JSON.parse(body))
        raise KeyFetchError, "JWKS from #{@url} contains no keys" if set.none?

        set
      end
    end
  end
end

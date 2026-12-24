# frozen_string_literal: true

require "logger"
require_relative "error_responder"
require_relative "errors"
require_relative "scopes"
require_relative "verifier"

module RackJwtVerifier
  # The primary middleware class responsible for intercepting requests,
  # extracting the JWT, verifying it, and injecting the user's details
  # into the Rack environment.
  class Middleware
    # The default key in the Rack environment used to store the verified JWT payload.
    # This can be accessed by downstream applications (e.g., Rails controllers)
    # to retrieve the authenticated user's details.
    RACK_ENV_PAYLOAD_KEY = "rack_jwt_verifier.payload"

    # Rack env key of the verified JOSE header (`alg`, `kid`, `typ`, ...).
    RACK_ENV_HEADER_KEY = "rack_jwt_verifier.header"

    # Rack env key of the Token that RackJwtVerifier.token(env) returns. Set
    # next to the payload, and wherever :env_key puts that.
    RACK_ENV_TOKEN_KEY = "rack_jwt_verifier.token"

    # Rack env key of the ErrorResponder in use, for ControllerHelpers.
    RACK_ENV_RESPONDER_KEY = "rack_jwt_verifier.error_responder"

    # Seconds a client is told to wait before retrying after a 503.
    RETRY_AFTER_SECONDS = ErrorResponder::RETRY_AFTER_SECONDS

    # Status and default plain-text body for each refusal reason.
    ERROR_RESPONSES = ErrorResponder::RESPONSES

    # The options handled here; the rest belong to the Verifier.
    OPTIONS = %i[
      env_key json_errors logger on_error require_iss_aud require_scopes require_token resource_metadata skip
    ].freeze

    # Used when neither a :logger option nor env["rack.logger"] is available.
    NULL_LOGGER = Logger.new(IO::NULL)

    # @param app [#call] The downstream Rack application.
    # @param options [Hash] Middleware options, plus those of Verifier. Any other option is refused.
    # @option options [Boolean] :require_token Reject requests that carry no Bearer token
    #   (default: false, pass through).
    # @option options [Logger] :logger Logger for verification failures
    #   (default: env["rack.logger"], else silent).
    # @option options [String] :env_key Rack env key that receives the payload
    #   (default: RACK_ENV_PAYLOAD_KEY).
    # @option options [Array<String, Regexp, #call>] :skip Paths (exact string, regexp) or
    #   predicates on env that bypass the middleware. Strings and regexps see the path as a
    #   router does, without repeated or trailing slashes; a callable gets the raw env.
    # @option options [Boolean] :json_errors Render 401/503 bodies as JSON
    #   `{"error", "error_description"}` (default: plain text).
    # @option options [#call] :on_error `->(env, reason, exception) { rack_response or nil }`
    #   to customise refusals.
    # @option options [Array<String>] :require_scopes Scopes every token must grant; a token
    #   lacking one gets a 403 with an `insufficient_scope` challenge. Implies :require_token.
    # @option options [Boolean] :require_iss_aud Refuse to boot unless decode_options carries
    #   both :iss and :aud (default: true). `false` logs a warning instead.
    # @option options [String] :resource_metadata https:// URL of this resource's RFC 9728
    #   metadata document, added to every WWW-Authenticate challenge (default: none).
    # @raise [ConfigurationError] for an unusable option set.
    def initialize(app, options = {})
      Verifier.reject_unknown_options!(options, OPTIONS | Verifier::OPTIONS)
      @app = app
      @logger = options[:logger]
      @env_key = options.fetch(:env_key, RACK_ENV_PAYLOAD_KEY)
      @skip = validate_skip_rules(Array(options[:skip]))
      @responder = ErrorResponder.new(json_errors: options.fetch(:json_errors, false), on_error: options[:on_error],
                                      resource_metadata: options[:resource_metadata])
      @require_scopes = validate_required_scopes(options[:require_scopes])
      @require_token = resolve_require_token(options)

      # The Verifier instance is initialized with options (like public_key_url)
      # and is responsible for all crypto and key management.
      @verifier = Verifier.new(options.slice(*Verifier::OPTIONS))

      enforce_claim_policy(options)
    end

    def call(env)
      return @app.call(env) if skip?(env)

      env[RACK_ENV_RESPONDER_KEY] = @responder
      token = extract_token(env)

      # With no token the request is passed down the stack and the application
      # decides how to treat the unauthenticated state — unless require_token
      # is set, in which case it is rejected here.
      unless token
        return refuse(env, :missing_token, nil) if @require_token

        return @app.call(env)
      end

      # Only the verification step is guarded: a JWT::DecodeError raised by the
      # downstream application must propagate, not be turned into a 401 here.
      begin
        # Use the Verifier to handle the complex crypto and validation logic
        verified = @verifier.verify_token(token)
      rescue JWT::DecodeError => e
        # Invalid signature, expired, bad claim: the client's problem.
        logger(env).warn { "rack_jwt_verifier: token rejected: #{e.message}" }
        return refuse(env, :invalid_token, e)
      rescue KeyFetchError => e
        # We could not obtain the key to check the token: our problem, not the
        # client's, so answer 503 rather than 401.
        logger(env).error { "rack_jwt_verifier: #{describe(e)}" }
        return refuse(env, :key_unavailable, e)
      rescue ReplayCacheError => e
        logger(env).error { "rack_jwt_verifier: #{e.message}" }
        return refuse(env, :replay_cache_unavailable, e)
      end

      missing = Scopes.missing(verified.claims, @require_scopes)
      unless missing.empty?
        error = InsufficientScopeError.new(required: @require_scopes, missing: missing)
        logger(env).warn { "rack_jwt_verifier: #{error.message}" }
        return refuse(env, :insufficient_scope, error)
      end

      # On successful verification, store the results in the Rack environment
      env[@env_key] = verified.claims
      env[RACK_ENV_HEADER_KEY] = verified.header
      env[RACK_ENV_TOKEN_KEY] = verified

      @app.call(env)
    end

    private

    def refuse(env, reason, error)
      @responder.call(env, reason, error)
    end

    # A KeyFetchError ends up in response bodies, so its message may leave out
    # details of the exception behind it. The log gets them.
    def describe(error)
      cause = error.cause&.message
      cause.nil? || error.message.include?(cause) ? error.message : "#{error.message}: #{cause}"
    end

    # Extracts the JWT from the standard Authorization header format: "Bearer <token>".
    # The scheme is matched case-insensitively (RFC 7235 §2.1).
    def extract_token(env)
      # Rack converts HTTP_AUTHORIZATION header to ENV['HTTP_AUTHORIZATION']
      auth_header = env["HTTP_AUTHORIZATION"]

      return nil unless auth_header

      scheme, token = auth_header.strip.split(/\s+/, 2)
      return nil unless scheme&.casecmp?("bearer")

      token = token&.strip
      token.nil? || token.empty? ? nil : token
    end

    # A skip rule is an exact path string, a regexp matched against the path,
    # or a callable given the whole env.
    def skip?(env)
      return false if @skip.empty?

      path = normalize_path("#{env['SCRIPT_NAME']}#{env['PATH_INFO']}")
      @skip.any? do |rule|
        case rule
        when String then rule == path
        when Regexp then rule.match?(path)
        else rule.call(env)
        end
      end
    end

    # Repeated and trailing slashes do not matter to a router (Rails' drops them
    # before matching), so they must not matter here either: "//api" would be
    # judged as one path and served as another. Percent-escapes and dot segments
    # do make a different path, to a router as well as here. Done on the bytes,
    # because #squeeze raises on a path that is not valid UTF-8.
    def normalize_path(path)
      squeezed = path.b.squeeze("/")
      squeezed = squeezed.delete_suffix("/") unless squeezed == "/"
      squeezed.force_encoding(path.encoding)
    end

    # String rules are normalised like the path, or "/health/" could never match.
    def validate_skip_rules(rules)
      rules.map do |rule|
        next normalize_path(rule) if rule.is_a?(String)
        next rule if rule.is_a?(Regexp) || rule.respond_to?(:call)

        raise ConfigurationError, "skip: entries must be a String, a Regexp or respond to #call (got #{rule.inspect})"
      end
    end

    def validate_required_scopes(scopes)
      list = Array(scopes).map(&:to_s)
      if list.any?(&:empty?)
        raise ConfigurationError, "require_scopes: entries must be non-empty strings (got #{scopes.inspect})"
      end

      list.uniq.freeze
    end

    # A required scope can only be checked on a token, so require_scopes
    # implies require_token; saying otherwise explicitly is a contradiction.
    def resolve_require_token(options)
      return options.fetch(:require_token, false) if @require_scopes.empty?

      if options.key?(:require_token) && !options[:require_token]
        raise ConfigurationError, "require_scopes: needs a token to check; drop require_token: false"
      end

      true
    end

    def logger(env)
      @logger || env["rack.logger"] || NULL_LOGGER
    end

    # A key alone proves who signed the token, not who it was meant for — and
    # a shared secret proves even less. Both iss and aud must be checked
    # unless the operator explicitly opts out, in which case they get the
    # warning instead.
    def enforce_claim_policy(options)
      decode_options = options.fetch(:decode_options, {})
      missing = %i[iss aud].reject { |claim| present?(decode_options[claim]) }
      return if missing.empty?

      if options.fetch(:require_iss_aud, true)
        raise ConfigurationError,
              "decode_options must set #{missing.map(&:inspect).join(' and ')} so only tokens issued by " \
              "your provider, for this application, are accepted. Pass require_iss_aud: false to opt out."
      end

      (@logger || Kernel).warn(
        "rack_jwt_verifier: #{missing.map(&:inspect).join(' and ')} not set in decode_options, so any " \
        "token signed by the configured key is accepted. Set decode_options: { iss: ..., aud: ... }."
      )
    end

    def present?(value)
      case value
      when nil then false
      when String then !value.strip.empty?
      when Array then value.any? { |v| present?(v) }
      else true
      end
    end
  end
end

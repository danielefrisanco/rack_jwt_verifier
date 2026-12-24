# frozen_string_literal: true

require 'spec_helper'
require 'securerandom'
require 'stringio'

RSpec.describe RackJwtVerifier::Verifier do
  # Helper to generate keys and tokens for testing
  let(:key_pair) { TestKeys.rsa(:issuer) }
  let(:public_key_pem) { key_pair.public_key.to_pem }

  let(:key_url) { 'https://sso.example.com/api/v1/public_key' }
  let(:cache_key) { described_class::PUBLIC_KEY_CACHE_KEY }
  let(:payload) { { 'iss' => 'test_issuer', 'user_id' => 123 } }

  # A cache that always misses unless an example says otherwise, so every
  # verify goes to the (stubbed) network by default.
  let(:mock_cache) { instance_double(RackJwtVerifier::InProcessCache, read: nil, write: nil) }
  let(:verifier) { described_class.new(public_key_url: key_url, cache_store: mock_cache) }

  # Token expires in 5 minutes (300 seconds) unless the claims say otherwise
  let(:valid_token) { token_with }

  def token_with(signer: key_pair, **claims)
    base = payload.merge('exp' => Time.now.to_i + 300)
    JWT.encode(base.merge(claims.transform_keys(&:to_s)), signer, 'RS256')
  end

  def verifier_with(**options)
    described_class.new(public_key_url: key_url, cache_store: mock_cache, **options)
  end

  # A self-signed X.509 certificate carrying the given RSA key's public half.
  def certificate_pem_for(rsa)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=sso.example.com')
    cert.public_key = rsa.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.sign(rsa, OpenSSL::Digest.new('SHA256'))
    cert.to_pem
  end

  def jwks_json(kids_to_keys)
    set = JWT::JWK::Set.new(kids_to_keys.map { |kid, key| JWT::JWK.new(key, kid: kid) })
    JSON.generate(set.export)
  end

  # Set up a successful key fetch stub before each test
  before do
    stub_request(:get, key_url).to_return(status: 200, body: public_key_pem)
  end

  # --- Configuration ---

  describe 'configuration' do
    it 'requires exactly one key source' do
      expect { described_class.new({}) }
        .to raise_error(RackJwtVerifier::ConfigurationError,
                        /exactly one of :public_key, :public_key_url, :jwks_url, :shared_secret, :jwks must/)
      expect { described_class.new(public_key_url: key_url, jwks_url: key_url) }
        .to raise_error(RackJwtVerifier::ConfigurationError, /got :public_key_url and :jwks_url/)
    end

    context 'unknown options' do
      it 'refuses them, naming each one' do
        expect { described_class.new(public_key: public_key_pem, requre_typ: 'at+jwt', foo: 1) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /unknown options :requre_typ, :foo; known options are/)
      end

      it 'refuses a known option given as a String, which would be ignored' do
        expect { described_class.new(public_key: public_key_pem, 'require_typ' => 'at+jwt') }
          .to raise_error(RackJwtVerifier::ConfigurationError, /unknown option "require_typ"/)
      end

      it 'refuses a middleware option, which the Verifier would not act on' do
        expect { described_class.new(public_key: public_key_pem, require_scopes: ['a']) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /unknown option :require_scopes/)
      end
    end

    context 'decode_options that would get around the policy' do
      # ruby-jwt looks at "algorithm" before the policy-checked :algorithms, so
      # this used to accept unsigned tokens.
      it 'refuses String keys' do
        expect { described_class.new(public_key: public_key_pem, decode_options: { 'algorithm' => 'none' }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /must be Symbols \(got "algorithm"\)/)
      end

      it 'refuses :key, which ruby-jwt ignores' do
        expect { described_class.new(public_key: public_key_pem, decode_options: { key: public_key_pem }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /decode_options\[:key\] has no effect.*jwks:/)
      end
    end

    context 'public_key_url validation' do
      it 'rejects a plain http:// URL by default' do
        expect { described_class.new(public_key_url: 'http://sso.example.com/key') }
          .to raise_error(RackJwtVerifier::ConfigurationError, %r{must be an https:// URL})
      end

      it 'accepts a plain http:// URL when allow_insecure_http is true' do
        expect { described_class.new(public_key_url: 'http://sso.example.com/key', allow_insecure_http: true) }
          .not_to raise_error
      end

      it 'rejects a non-HTTP scheme even with allow_insecure_http' do
        expect { described_class.new(public_key_url: 'ftp://sso.example.com/key', allow_insecure_http: true) }
          .to raise_error(RackJwtVerifier::ConfigurationError, %r{must be an https:// URL})
      end

      it 'rejects a string that is not a URL' do
        expect { described_class.new(public_key_url: 'not a url at all') }
          .to raise_error(RackJwtVerifier::ConfigurationError, /not a valid URL/)
      end
    end

    it 'validates jwks_url the same way' do
      expect { described_class.new(jwks_url: 'http://sso.example.com/jwks') }
        .to raise_error(RackJwtVerifier::ConfigurationError, %r{jwks_url must be an https:// URL})
    end

    context 'algorithms' do
      let(:ec_key) { OpenSSL::PKey::EC.generate('prime256v1') }
      let(:es256_token) { JWT.encode(payload.merge('exp' => Time.now.to_i + 300), ec_key, 'ES256') }

      it 'rejects anything but RS256 by default' do
        expect { described_class.new(public_key: ec_key).verify(es256_token) }
          .to raise_error(JWT::IncorrectAlgorithm)
      end

      it 'accepts an ES256 token when algorithms includes it' do
        v = described_class.new(public_key: ec_key, algorithms: %w[RS256 ES256])
        expect(v.verify(es256_token)).to include('user_id' => 123)
      end

      it 'does not let the RS256 default override an algorithms list given in decode_options' do
        v = described_class.new(public_key: ec_key, decode_options: { algorithms: ['ES256'] })
        expect(v.verify(es256_token)).to include('user_id' => 123)
      end

      it 'lets an explicit decode_options algorithm win over the list' do
        v = described_class.new(public_key: ec_key, algorithms: ['ES256'], decode_options: { algorithm: 'RS256' })
        expect { v.verify(es256_token) }.to raise_error(JWT::IncorrectAlgorithm)
      end
    end

    context 'http timeout' do
      def expect_connection_with(timeout)
        expect(Net::HTTP).to receive(:start)
          .with('sso.example.com', 443, hash_including(use_ssl: true, open_timeout: timeout, read_timeout: timeout))
          .and_call_original
      end

      it 'applies the default timeout to the key fetch' do
        expect_connection_with(described_class::DEFAULT_HTTP_TIMEOUT)
        verifier.verify(valid_token)
      end

      it 'applies a custom http_timeout to the key fetch' do
        expect_connection_with(1.5)
        verifier_with(http_timeout: 1.5).verify(valid_token)
      end
    end
  end

  describe 'standalone require' do
    it 'can be required and instantiated without the top-level entry point' do
      lib = File.expand_path('../../lib', __dir__)
      script = 'require "rack_jwt_verifier/verifier"; ' \
               'RackJwtVerifier::Verifier.new(public_key_url: "https://sso.example.com/key"); ' \
               'print "ok"'
      output = IO.popen([RbConfig.ruby, '-I', lib, '-e', script], err: %i[child out], &:read)
      expect(output).to eq('ok')
    end
  end

  # --- Shared secret (HMAC) ---

  describe 'shared_secret' do
    let(:secret) { 'x' * 64 }
    let(:hs_payload) { payload.merge('exp' => Time.now.to_i + 300) }

    def hmac_token(alg = 'HS256', key = secret)
      JWT.encode(hs_payload, key, alg)
    end

    it 'verifies an HS256 token with a String secret and never touches the network' do
      v = described_class.new(shared_secret: secret)
      expect(v.verify(hmac_token)).to include('user_id' => 123)
      expect(v.algorithms).to eq(['HS256'])
      expect(WebMock).not_to have_requested(:get, key_url)
    end

    it 'reads the secret from the environment with { env: NAME }' do
      allow(ENV).to receive(:fetch).and_call_original
      allow(ENV).to receive(:fetch).with('JWT_SERVICE_SECRET').and_return(secret)
      v = described_class.new(shared_secret: { env: 'JWT_SERVICE_SECRET' })
      expect(v.verify(hmac_token)).to include('user_id' => 123)
    end

    it 'fails at boot when the named environment variable is unset' do
      expect { described_class.new(shared_secret: { env: 'RACK_JWT_VERIFIER_SPEC_UNSET_VAR' }) }
        .to raise_error(RackJwtVerifier::ConfigurationError, /RACK_JWT_VERIFIER_SPEC_UNSET_VAR is not set/)
    end

    it 'rejects a token signed with a different secret' do
      v = described_class.new(shared_secret: secret)
      expect { v.verify(hmac_token('HS256', 'y' * 64)) }.to raise_error(JWT::VerificationError)
    end

    it 'rejects an RS256 token even though it has a public key inside it' do
      v = described_class.new(shared_secret: secret)
      expect { v.verify(valid_token) }.to raise_error(JWT::IncorrectAlgorithm)
    end

    it 'accepts HS384 and HS512 when listed' do
      v = described_class.new(shared_secret: secret, algorithms: %w[HS256 HS384 HS512])
      expect(v.verify(hmac_token('HS384'))).to include('user_id' => 123)
      expect(v.verify(hmac_token('HS512'))).to include('user_id' => 123)
    end

    context 'secret length (RFC 7518 §3.2)' do
      it 'requires 32 bytes for HS256' do
        expect { described_class.new(shared_secret: 'x' * 31) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /at least 32 bytes for HS256 \(got 31\)/)
        expect { described_class.new(shared_secret: 'x' * 32) }.not_to raise_error
      end

      it 'requires 48 bytes for HS384 and 64 for HS512' do
        expect { described_class.new(shared_secret: 'x' * 47, algorithms: ['HS384']) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /at least 48 bytes/)
        expect { described_class.new(shared_secret: 'x' * 63, algorithms: ['HS512']) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /at least 64 bytes/)
      end

      it 'requires the longest listed algorithm to be satisfied' do
        expect { described_class.new(shared_secret: 'x' * 40, algorithms: %w[HS256 HS512]) }
          .to raise_error(RackJwtVerifier::ConfigurationError, %r{at least 64 bytes for HS256/HS512})
      end

      it 'counts bytes, not characters' do
        expect { described_class.new(shared_secret: 'é' * 16) } # 32 bytes in UTF-8
          .not_to raise_error
      end

      it 'rejects an empty secret' do
        expect { described_class.new(shared_secret: '') }
          .to raise_error(RackJwtVerifier::ConfigurationError, /must not be empty/)
      end
    end

    context 'algorithm-confusion guardrails' do
      it 'refuses a shared secret next to a public key' do
        expect { described_class.new(shared_secret: secret, public_key: public_key_pem) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /got :public_key and :shared_secret/)
      end

      it 'refuses an asymmetric algorithm with a shared secret' do
        expect { described_class.new(shared_secret: secret, algorithms: %w[HS256 RS256]) }
          .to raise_error(RackJwtVerifier::ConfigurationError, %r{only works with HS256/HS384/HS512; remove RS256})
      end

      it 'refuses an HMAC algorithm with a public key' do
        expect { described_class.new(public_key: public_key_pem, algorithms: %w[RS256 HS256]) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /HS256 require shared_secret/)
      end

      it 'refuses an HMAC algorithm smuggled in through decode_options' do
        expect { described_class.new(public_key: public_key_pem, decode_options: { algorithms: ['HS256'] }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /HS256 require shared_secret/)
        expect { described_class.new(jwks_url: 'https://sso.example.com/jwks', decode_options: { algorithm: 'hs256' }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /hs256 require shared_secret/)
      end

      it 'refuses "none" in any spelling and any configuration' do
        expect { described_class.new(shared_secret: secret, algorithms: %w[HS256 none]) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /"none" is not an acceptable algorithm/)
        expect { described_class.new(public_key: public_key_pem, algorithms: ['NONE']) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /"none"/)
        expect { described_class.new(public_key: public_key_pem, decode_options: { algorithm: 'none' }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /"none"/)
      end

      it 'refuses an empty algorithm list' do
        expect { described_class.new(public_key: public_key_pem, algorithms: []) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /at least one algorithm/)
      end

      it 'never verifies an unsigned token' do
        unsigned = JWT.encode(hs_payload, nil, 'none')
        expect { described_class.new(shared_secret: secret).verify(unsigned) }.to raise_error(JWT::IncorrectAlgorithm)
        expect { described_class.new(public_key: public_key_pem).verify(unsigned) }.to raise_error(JWT::IncorrectAlgorithm)
      end
    end
  end

  # --- Static key ---

  describe 'static public_key' do
    it 'verifies with a PEM public key and never touches the network' do
      v = described_class.new(public_key: public_key_pem)
      expect(v.verify(valid_token)).to include('user_id' => 123)
      expect(WebMock).not_to have_requested(:get, key_url)
    end

    it 'accepts an X.509 certificate PEM' do
      v = described_class.new(public_key: certificate_pem_for(key_pair))
      expect(v.verify(valid_token)).to include('user_id' => 123)
    end

    it 'accepts an OpenSSL::PKey object' do
      v = described_class.new(public_key: key_pair.public_key)
      expect(v.verify(valid_token)).to include('user_id' => 123)
    end

    it 'rejects a token signed by a different key' do
      v = described_class.new(public_key: public_key_pem)
      expect { v.verify(token_with(signer: OpenSSL::PKey::RSA.generate(2048))) }
        .to raise_error(JWT::VerificationError)
    end

    it 'raises ConfigurationError at boot for a key that does not parse' do
      expect { described_class.new(public_key: 'not a key') }
        .to raise_error(RackJwtVerifier::ConfigurationError, /public_key is not a valid PEM/)
    end
  end

  # --- Key Fetching and Caching ---

  describe 'public key retrieval' do
    it 'fetches the key from the remote URL on a cache miss and writes it to the cache' do
      expect(mock_cache).to receive(:read).with(a_string_starting_with(cache_key)).and_return(nil)
      expect(mock_cache).to receive(:write)
        .with(a_string_starting_with(cache_key), public_key_pem, expires_in: described_class::CACHE_TTL_SECONDS)

      expect(verifier.verify(valid_token)).to include('user_id' => 123)
      expect(WebMock).to have_requested(:get, key_url).once
    end

    it 'uses the cached key and never touches the network on a cache hit' do
      expect(mock_cache).to receive(:read).with(a_string_starting_with(cache_key)).and_return(public_key_pem).twice
      expect(mock_cache).not_to receive(:write)

      2.times { verifier.verify(valid_token) }

      expect(WebMock).not_to have_requested(:get, key_url)
    end

    it 'defaults to an in-process cache that holds the key across calls' do
      default_verifier = described_class.new(public_key_url: key_url)

      3.times { default_verifier.verify(valid_token) }

      expect(WebMock).to have_requested(:get, key_url).once
    end

    it 'identifies itself with a User-Agent and an Accept header' do
      verifier.verify(valid_token)

      expect(WebMock).to have_requested(:get, key_url).with(
        headers: {
          'User-Agent' => "rack_jwt_verifier/#{RackJwtVerifier::VERSION}",
          'Accept' => 'application/x-pem-file, text/plain, */*'
        }
      )
    end

    it 'accepts an X.509 certificate PEM served at the URL' do
      stub_request(:get, key_url).to_return(status: 200, body: certificate_pem_for(key_pair))
      expect(verifier.verify(valid_token)).to include('user_id' => 123)
    end

    it 'honours a custom cache_ttl' do
      expect(mock_cache).to receive(:write).with(anything, public_key_pem, expires_in: 42)
      verifier_with(cache_ttl: 42).verify(valid_token)
    end

    it 'scopes the cache key to the URL so verifiers sharing a store do not collide' do
      other_url = 'https://other-sso.example.com/key'
      other_key = OpenSSL::PKey::RSA.generate(2048)
      stub_request(:get, other_url).to_return(status: 200, body: other_key.public_key.to_pem)
      shared = RackJwtVerifier::InProcessCache.new

      first  = described_class.new(public_key_url: key_url, cache_store: shared)
      second = described_class.new(public_key_url: other_url, cache_store: shared)

      expect(first.verify(valid_token)).to include('user_id' => 123)
      expect(second.verify(token_with(signer: other_key))).to include('user_id' => 123)
      expect(WebMock).to have_requested(:get, other_url).once
    end

    it 'fetches only once when many threads miss the cache simultaneously' do
      shared = described_class.new(public_key_url: key_url, cache_store: RackJwtVerifier::InProcessCache.new)
      results = Array.new(8) { Thread.new { shared.verify(valid_token)['user_id'] } }.map(&:value)

      expect(results).to all(eq(123))
      expect(WebMock).to have_requested(:get, key_url).once
    end

    context 'when the cache store is broken' do
      let(:log_io) { StringIO.new }
      let(:broken_cache) { instance_double(RackJwtVerifier::InProcessCache) }
      let(:resilient) do
        described_class.new(public_key_url: key_url, cache_store: broken_cache, logger: Logger.new(log_io))
      end

      it 'treats a failing read as a miss and still verifies' do
        allow(broken_cache).to receive(:read).and_raise(IOError, 'connection refused')
        allow(broken_cache).to receive(:write)
        expect(resilient.verify(valid_token)).to include('user_id' => 123)
        expect(log_io.string).to include('cache read failed').and include('connection refused')
      end

      it 'ignores a failing write and still verifies' do
        allow(broken_cache).to receive(:read).and_return(nil)
        allow(broken_cache).to receive(:write).and_raise(IOError, 'connection refused')
        expect(resilient.verify(valid_token)).to include('user_id' => 123)
        expect(log_io.string).to include('cache write failed')
      end

      it 'falls back to one fetch per call until the store recovers' do
        allow(broken_cache).to receive(:read).and_raise(IOError)
        allow(broken_cache).to receive(:write)
        2.times { resilient.verify(valid_token) }
        expect(WebMock).to have_requested(:get, key_url).twice
      end
    end

    context 'key rotation' do
      let(:rotating) { described_class.new(public_key_url: key_url, cache_store: RackJwtVerifier::InProcessCache.new) }
      let(:new_key) { OpenSSL::PKey::RSA.generate(2048) }

      before do
        rotating.verify(valid_token) # warm the cache with the old key
        stub_request(:get, key_url).to_return(status: 200, body: new_key.public_key.to_pem)
      end

      it 'refetches the key and retries when a signature does not verify' do
        expect(rotating.verify(token_with(signer: new_key))).to include('user_id' => 123)
        expect(WebMock).to have_requested(:get, key_url).twice
      end

      it 'still rejects a token that does not verify against the refetched key' do
        expect { rotating.verify(token_with(signer: OpenSSL::PKey::RSA.generate(2048))) }
          .to raise_error(JWT::VerificationError)
        expect(WebMock).to have_requested(:get, key_url).twice
      end

      it 'does not refetch again within refetch_interval' do
        rotating.verify(token_with(signer: new_key))
        expect { rotating.verify(token_with(signer: OpenSSL::PKey::RSA.generate(2048))) }
          .to raise_error(JWT::VerificationError)
        expect(WebMock).to have_requested(:get, key_url).twice
      end

      it 'refetches again once refetch_interval allows it' do
        eager = described_class.new(public_key_url: key_url, cache_store: RackJwtVerifier::InProcessCache.new,
                                    refetch_interval: 0)
        eager.verify(token_with(signer: new_key))
        expect { eager.verify(token_with(signer: OpenSSL::PKey::RSA.generate(2048))) }
          .to raise_error(JWT::VerificationError)
        # cold fetch + one refetch per bad signature
        expect(WebMock).to have_requested(:get, key_url).times(3)
      end
    end

    context 'when the key fetch fails' do
      it 'raises a KeyFetchError on a non-200 response' do
        stub_request(:get, key_url).to_return(status: 404)
        expect { verifier.verify(valid_token) }
          .to raise_error(described_class::KeyFetchError, /Failed to fetch public key.*404/)
      end

      it 'raises a KeyFetchError on an invalid key body and does not cache it' do
        # A 200 that is not a key must never be cached, or every request would
        # fail for the whole TTL even after the SSO recovers.
        expect(mock_cache).not_to receive(:write)
        stub_request(:get, key_url).to_return(status: 200, body: 'Not a valid PEM key format')

        expect { verifier.verify(valid_token) }
          .to raise_error(described_class::KeyFetchError, /Error processing public key/)
      end

      it 'recovers on the next call once the endpoint serves a real key again' do
        recovering = described_class.new(public_key_url: key_url, cache_store: RackJwtVerifier::InProcessCache.new)

        stub_request(:get, key_url).to_return(status: 200, body: '<html>maintenance</html>')
        expect { recovering.verify(valid_token) }.to raise_error(described_class::KeyFetchError)

        stub_request(:get, key_url).to_return(status: 200, body: public_key_pem)
        expect(recovering.verify(valid_token)).to include('user_id' => 123)
      end

      it 'never follows a redirect, so a 3xx cannot steer the fetch to another host' do
        stub_request(:get, key_url).to_return(status: 302, headers: { 'Location' => 'http://evil.example.com/key' })
        expect { verifier.verify(valid_token) }
          .to raise_error(described_class::KeyFetchError, /Failed to fetch public key.*302/)
        expect(WebMock).not_to have_requested(:get, 'http://evil.example.com/key')
      end

      it 'raises a KeyFetchError when the request times out' do
        stub_request(:get, key_url).to_timeout
        expect { verifier.verify(valid_token) }
          .to raise_error(described_class::KeyFetchError, /Timed out fetching public key/)
      end

      it 'raises a KeyFetchError when the response body exceeds the size cap' do
        expect(mock_cache).not_to receive(:write)
        oversized = 'A' * (described_class::MAX_KEY_RESPONSE_BYTES + 1)
        stub_request(:get, key_url).to_return(status: 200, body: oversized)

        expect { verifier.verify(valid_token) }
          .to raise_error(described_class::KeyFetchError, /exceeds/)
      end
    end
  end

  # --- JWKS ---

  describe 'jwks_url' do
    let(:jwks_url) { 'https://sso.example.com/.well-known/jwks.json' }
    let(:second_key) { OpenSSL::PKey::RSA.generate(2048) }
    let(:jwks_verifier) { described_class.new(jwks_url: jwks_url, cache_store: RackJwtVerifier::InProcessCache.new) }

    def kid_token(kid, key)
      JWT.encode(payload.merge('exp' => Time.now.to_i + 300), key, 'RS256', kid: kid)
    end

    before { stub_request(:get, jwks_url).to_return(status: 200, body: jwks_json('k1' => key_pair)) }

    it 'verifies a token whose kid is in the set' do
      expect(jwks_verifier.verify(kid_token('k1', key_pair))).to include('user_id' => 123)
      expect(WebMock).to have_requested(:get, jwks_url).once
    end

    it 'caches the JWKS body under its own namespace' do
      expect(mock_cache).to receive(:write)
        .with(a_string_starting_with(described_class::JWKS_CACHE_KEY), jwks_json('k1' => key_pair),
              expires_in: anything)
      described_class.new(jwks_url: jwks_url, cache_store: mock_cache).verify(kid_token('k1', key_pair))
    end

    it 'sends a JSON Accept header' do
      jwks_verifier.verify(kid_token('k1', key_pair))
      expect(WebMock).to have_requested(:get, jwks_url)
        .with(headers: { 'Accept' => 'application/jwk-set+json, application/json, */*' })
    end

    it 'rejects a token whose kid is not in the set, after one refetch' do
      expect { jwks_verifier.verify(kid_token('nope', key_pair)) }
        .to raise_error(JWT::DecodeError, /Could not find public key for kid nope/)
      expect(WebMock).to have_requested(:get, jwks_url).twice
    end

    it 'picks up a newly rotated key on an unknown kid' do
      jwks_verifier.verify(kid_token('k1', key_pair))
      stub_request(:get, jwks_url).to_return(status: 200, body: jwks_json('k1' => key_pair, 'k2' => second_key))

      expect(jwks_verifier.verify(kid_token('k2', second_key))).to include('user_id' => 123)
      expect(WebMock).to have_requested(:get, jwks_url).twice
    end

    it 'rate-limits refetches triggered by unknown kids' do
      expect { jwks_verifier.verify(kid_token('nope', key_pair)) }.to raise_error(JWT::DecodeError)
      expect { jwks_verifier.verify(kid_token('nope2', key_pair)) }.to raise_error(JWT::DecodeError)
      expect(WebMock).to have_requested(:get, jwks_url).twice
    end

    it 'rejects a token signed by a different key even when the kid matches' do
      expect { jwks_verifier.verify(kid_token('k1', second_key)) }.to raise_error(JWT::VerificationError)
    end

    it 'rejects a token with no kid by default' do
      expect { jwks_verifier.verify(valid_token) }.to raise_error(JWT::DecodeError, /kid/)
    end

    it 'accepts a token with no kid when allow_nil_kid is set' do
      lenient = described_class.new(jwks_url: jwks_url, cache_store: RackJwtVerifier::InProcessCache.new,
                                    decode_options: { allow_nil_kid: true })
      expect(lenient.verify(valid_token)).to include('user_id' => 123)
    end

    it 'verifies an ES256 token from an EC JWK when algorithms allows it' do
      ec_key = OpenSSL::PKey::EC.generate('prime256v1')
      stub_request(:get, jwks_url).to_return(status: 200, body: jwks_json('ec1' => ec_key))
      v = described_class.new(jwks_url: jwks_url, algorithms: ['ES256'], cache_store: RackJwtVerifier::InProcessCache.new)
      token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), ec_key, 'ES256', kid: 'ec1')
      expect(v.verify(token)).to include('user_id' => 123)
    end

    context 'when the JWKS is unusable' do
      let(:strict) { described_class.new(jwks_url: jwks_url, cache_store: mock_cache) }

      it 'raises KeyFetchError and does not cache a set with no keys' do
        expect(mock_cache).not_to receive(:write)
        stub_request(:get, jwks_url).to_return(status: 200, body: '{"keys":[]}')
        expect { strict.verify(kid_token('k1', key_pair)) }
          .to raise_error(described_class::KeyFetchError, /contains no keys/)
      end

      it 'raises KeyFetchError and does not cache a body that is not JSON' do
        expect(mock_cache).not_to receive(:write)
        stub_request(:get, jwks_url).to_return(status: 200, body: '<html>maintenance</html>')
        expect { strict.verify(kid_token('k1', key_pair)) }
          .to raise_error(described_class::KeyFetchError, /Error processing public key/)
      end

      it 'raises KeyFetchError when the endpoint is down' do
        stub_request(:get, jwks_url).to_return(status: 502)
        expect { strict.verify(kid_token('k1', key_pair)) }
          .to raise_error(described_class::KeyFetchError, /502/)
      end
    end
  end

  # --- In-process key set ---

  describe 'jwks' do
    let(:second_key) { TestKeys.rsa(:second) }

    def kid_token(kid, key, **claims)
      JWT.encode(payload.merge('exp' => Time.now.to_i + 300).merge(claims), key, 'RS256', { kid: kid }.compact)
    end

    def document(kids_to_keys)
      JSON.parse(jwks_json(kids_to_keys))
    end

    def expect_refused_at_boot(jwks, message)
      expect { described_class.new(jwks: jwks) }.to raise_error(RackJwtVerifier::ConfigurationError, message)
    end

    shared_examples 'a two-key set' do
      it 'selects the key by kid and never touches the network' do
        v = described_class.new(jwks: jwks)
        expect(v.verify(kid_token('k1', key_pair))).to include('user_id' => 123)
        expect(v.verify(kid_token('k2', second_key))).to include('user_id' => 123)
        expect(WebMock).not_to have_requested(:any, //)
      end

      it 'rejects an unknown kid, a missing kid and a signature by the other key' do
        v = described_class.new(jwks: jwks)
        expect { v.verify(kid_token('nope', key_pair)) }.to raise_error(JWT::DecodeError, /kid nope/)
        expect { v.verify(kid_token(nil, key_pair)) }.to raise_error(JWT::DecodeError, /kid/)
        expect { v.verify(kid_token('k1', second_key)) }.to raise_error(JWT::VerificationError)
      end
    end

    context 'as a Hash with String keys' do
      let(:jwks) { document('k1' => key_pair, 'k2' => second_key) }

      it_behaves_like 'a two-key set'

      it 'is read once: changing the Hash afterwards changes nothing' do
        v = described_class.new(jwks: jwks)
        jwks['keys'].clear
        expect(v.verify(kid_token('k1', key_pair))).to include('user_id' => 123)
      end
    end

    context 'as a Hash with Symbol keys' do
      let(:jwks) { JSON.parse(jwks_json('k1' => key_pair, 'k2' => second_key), symbolize_names: true) }

      it_behaves_like 'a two-key set'
    end

    context 'as a JWT::JWK::Set' do
      let(:jwks) { JWT::JWK::Set.new([JWT::JWK.new(key_pair, kid: 'k1'), JWT::JWK.new(second_key, kid: 'k2')]) }

      it_behaves_like 'a two-key set'

      it 'is copied: adding a key to the Set afterwards does not make it trusted' do
        v = described_class.new(jwks: jwks)
        jwks.add(JWT::JWK.new(TestKeys.rsa(:evil), kid: 'evil'))
        expect { v.verify(kid_token('evil', TestKeys.rsa(:evil))) }.to raise_error(JWT::DecodeError, /kid evil/)
      end
    end

    context 'as an Array of public keys' do
      def thumbprint(key)
        # RFC 7638 §3.1, spelled out: the required members, in lexicographic order.
        n, e = JWT::JWK.new(key.public_key).export.values_at(:n, :e)
        json = %({"e":"#{e}","kty":"RSA","n":"#{n}"})
        Base64.urlsafe_encode64(OpenSSL::Digest.digest('SHA256', json), padding: false)
      end

      it 'gives each PEM, certificate or OpenSSL::PKey its RFC 7638 thumbprint as kid' do
        third = TestKeys.rsa(:third)
        v = described_class.new(jwks: [public_key_pem, second_key.public_key, certificate_pem_for(third)])
        [key_pair, second_key, third].each do |key|
          expect(v.verify(kid_token(thumbprint(key), key))).to include('user_id' => 123)
        end
      end

      it 'refuses a PEM that does not parse, and anything that is not a key' do
        expect_refused_at_boot(['not a key'], /jwks: is not a usable key set/)
        expect_refused_at_boot([JWT::JWK.new(key_pair).export], /PEM strings or OpenSSL::PKey.*wrap JWK hashes/)
      end
    end

    it 'verifies an ES256 token when algorithms allows it' do
      ec_key = OpenSSL::PKey::EC.generate('prime256v1')
      v = described_class.new(jwks: document('ec1' => ec_key, 'k1' => key_pair), algorithms: ['ES256'])
      token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), ec_key, 'ES256', kid: 'ec1')
      expect(v.verify(token)).to include('user_id' => 123)
    end

    context 'as a callable' do
      let(:calls) { [] }
      let(:current) { { set: document('k1' => key_pair) } }
      let(:callable) do
        lambda do |options|
          calls << options
          current[:set]
        end
      end
      let(:v) { described_class.new(jwks: callable) }

      it 'is called for every verification and never cached' do
        v
        calls.clear
        3.times { v.verify(kid_token('k1', key_pair)) }
        expect(calls).to eq([{ kid: 'k1' }] * 3)
      end

      it 'follows a rotation: the new key verifies, the old one no longer does' do
        v.verify(kid_token('k1', key_pair))
        current[:set] = document('k2' => second_key)
        expect(v.verify(kid_token('k2', second_key))).to include('user_id' => 123)
        expect { v.verify(kid_token('k1', key_pair)) }.to raise_error(JWT::DecodeError, /kid k1/)
      end

      it 'passes on the signals a caching callable needs to refresh on an unknown kid' do
        cached = document('k1' => key_pair)
        caching = lambda do |options|
          cached = document('k1' => key_pair, 'k2' => second_key) if options[:kid_not_found] && options[:invalidate]
          cached
        end
        expect(described_class.new(jwks: caching).verify(kid_token('k2', second_key))).to include('user_id' => 123)
      end

      it 'signals invalidate: and retries when a signature does not verify (same kid, new key)' do
        cached = document('k1' => key_pair)
        caching = lambda do |options|
          cached = document('k1' => second_key) if options[:invalidate]
          cached
        end
        expect(described_class.new(jwks: caching).verify(kid_token('k1', second_key))).to include('user_id' => 123)
      end

      it 'rejects an unknown kid as a bad token' do
        expect { v.verify(kid_token('nope', key_pair)) }.to raise_error(JWT::DecodeError, /kid nope/)
      end

      it 'accepts a callable that takes no arguments, and any object with #call' do
        set = current[:set]
        holder = Class.new { define_method(:call) { set } }.new
        [-> { set }, proc { set }, holder, holder.method(:call)].each do |source|
          expect(described_class.new(jwks: source).verify(kid_token('k1', key_pair))).to include('user_id' => 123)
        end
      end

      it 'raises ConfigurationError at boot when its first call raises, saying why' do
        expect_refused_at_boot(-> { raise IOError, 'no database' }, /jwks: the callable raised IOError: no database/)
      end

      it 'raises ConfigurationError at boot when it returns something unusable' do
        expect_refused_at_boot(-> {}, /jwks: must be a JWKS Hash.*got NilClass/)
        expect_refused_at_boot(-> { { keys: [] } }, /jwks: contains no keys/)
      end

      it 'raises KeyFetchError, not a token error, when it fails later' do
        v
        current[:set] = { keys: [] }
        expect { v.verify(kid_token('k1', key_pair)) }
          .to raise_error(described_class::KeyFetchError, /jwks: contains no keys/)

        allow(callable).to receive(:call).and_raise(JWT::DecodeError, 'db host 10.0.0.1 is down')
        expect { v.verify(kid_token('k1', key_pair)) }
          .to raise_error(described_class::KeyFetchError, 'jwks: the callable raised JWT::DecodeError')
      end
    end

    context 'validation at boot' do
      it 'refuses an empty key set' do
        expect_refused_at_boot({ 'keys' => [] }, /jwks: contains no keys/)
        expect_refused_at_boot({}, /jwks: contains no keys/)
        expect_refused_at_boot([], /jwks: contains no keys/)
        expect_refused_at_boot(JWT::JWK::Set.new, /jwks: contains no keys/)
      end

      it 'refuses a set with several keys unless every one has a kid' do
        jwks = document('k1' => key_pair, 'k2' => second_key)
        jwks['keys'].last.delete('kid')
        expect_refused_at_boot(jwks, /jwks: every key needs a kid/)
      end

      it 'accepts a single key without a kid' do
        jwks = document('k1' => key_pair)
        jwks['keys'].first.delete('kid')
        v = described_class.new(jwks: jwks, decode_options: { allow_nil_kid: true })
        expect(v.verify(kid_token(nil, key_pair))).to include('user_id' => 123)
      end

      it 'refuses a symmetric key' do
        oct = { 'kty' => 'oct', 'kid' => 'hs', 'k' => Base64.urlsafe_encode64('x' * 32) }
        jwks = document('k1' => key_pair)
        jwks['keys'] << oct
        expect_refused_at_boot(jwks, /jwks: must hold public keys only/)
      end

      it 'refuses anything else' do
        expect_refused_at_boot(jwks_json('k1' => key_pair), /jwks: must be a JWKS Hash.*got String/)
        expect_refused_at_boot({ keys: [{ kty: 'RSA', kid: 'half' }] }, /jwks: is not a usable key set/)
      end

      it 'cannot be combined with another key source' do
        jwks = document('k1' => key_pair)
        expect { described_class.new(jwks: jwks, public_key: public_key_pem) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /got :public_key and :jwks/)
        expect { described_class.new(jwks: jwks, jwks_url: 'https://sso.example.com/jwks') }
          .to raise_error(RackJwtVerifier::ConfigurationError, /got :jwks_url and :jwks/)
      end
    end

    # What SecureSSOHub does up to 0.3.0: a placeholder public_key, and the real
    # key set handed to ruby-jwt. Deprecated in 0.4.0, refused in 0.5.0.
    describe 'the decode_options[:jwks] pass-through' do
      let(:log_io) { StringIO.new }

      it 'still works next to a public_key, with a deprecation warning' do
        loader = ->(_options) { document('k1' => key_pair, 'k2' => second_key) }
        v = described_class.new(public_key: public_key_pem, decode_options: { jwks: loader },
                                logger: Logger.new(log_io))
        expect(v.verify(kid_token('k2', second_key))).to include('user_id' => 123)
        expect(log_io.string).to match(/WARN.*decode_options\[:jwks\] is deprecated and will be refused in 0\.5\.0/)
      end

      it 'warns on stderr when there is no logger' do
        expect { described_class.new(public_key: public_key_pem, decode_options: { jwks: document('k1' => key_pair) }) }
          .to output(/decode_options\[:jwks\] is deprecated/).to_stderr
      end

      it 'is refused next to a key set, which used to win silently' do
        jwks = document('k1' => key_pair)
        [{ jwks: jwks }, { jwks_url: 'https://sso.example.com/jwks' }].each do |source|
          expect { described_class.new(**source, decode_options: { jwks: jwks }) }
            .to raise_error(RackJwtVerifier::ConfigurationError, /decode_options\[:jwks\] cannot be combined/)
        end
      end
    end
  end

  # --- Token type ---

  describe 'require_typ' do
    def typ_token(typ, **claims)
      JWT.encode(payload.merge('exp' => Time.now.to_i + 300).merge(claims.transform_keys(&:to_s)), key_pair, 'RS256',
                 { typ: typ }.compact)
    end

    def verifier_requiring(typ, **options)
      described_class.new(public_key: public_key_pem, require_typ: typ, **options)
    end

    ['at+jwt', 'AT+JWT', 'application/at+jwt', 'Application/AT+JWT'].each do |typ|
      it "accepts #{typ} for at+jwt, and the other way round" do
        expect(verifier_requiring('at+jwt').verify(typ_token(typ))).to include('user_id' => 123)
        expect(verifier_requiring(typ).verify(typ_token('at+jwt'))).to include('user_id' => 123)
      end
    end

    ['JWT', 'id+jwt', 'at+jwt2', 'text/at+jwt', '', 5].each do |typ|
      it "rejects #{typ.inspect}, naming the expected type" do
        expect { verifier_requiring('at+jwt').verify(typ_token(typ)) }
          .to raise_error(RackJwtVerifier::InvalidTokenTypeError, /expected at\+jwt, got/)
      end
    end

    it 'rejects a token without a typ, mentioning the option' do
      expect { verifier_requiring('at+jwt').verify(typ_token(nil)) }
        .to raise_error(RackJwtVerifier::InvalidTokenTypeError, 'Missing typ header: require_typ expects at+jwt')
    end

    it 'accepts any type in a list' do
      v = verifier_requiring(%w[at+jwt JWT])
      expect(v.verify(typ_token('jwt'))).to include('user_id' => 123)
      expect { v.verify(typ_token('id+jwt')) }
        .to raise_error(RackJwtVerifier::InvalidTokenTypeError, /expected at\+jwt or jwt, got/)
    end

    it 'does not check anything by default' do
      v = described_class.new(public_key: public_key_pem)
      [nil, 'JWT', 'whatever'].each { |typ| expect(v.verify(typ_token(typ))).to include('user_id' => 123) }
    end

    it 'is checked after the signature' do
      token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), TestKeys.rsa(:evil), 'RS256', typ: 'JWT')
      expect { verifier_requiring('at+jwt').verify(token) }.to raise_error(JWT::VerificationError)
    end

    it 'is checked before the replay guard, so a refused token does not burn its jti' do
      v = verifier_requiring('at+jwt', replay_cache: true)
      expect { v.verify(typ_token('JWT', jti: 'once')) }.to raise_error(RackJwtVerifier::InvalidTokenTypeError)
      expect(v.verify(typ_token('at+jwt', jti: 'once'))).to include('user_id' => 123)
    end

    it 'refuses an unusable value at boot' do
      ['', ' ', 'application/', [], [nil], [''], :'at+jwt', false].each do |typ|
        expect { verifier_requiring(typ) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /require_typ must be a non-empty String/)
      end
    end
  end

  # --- Token Verification ---

  describe '#verify_token' do
    it 'returns the verified claims together with the JOSE header' do
      token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), key_pair, 'RS256', kid: 'k1', typ: 'at+jwt')
      verified = verifier.verify_token(token)
      expect(verified).to be_a(RackJwtVerifier::Token)
      expect(verified.claims).to include(payload)
      expect(verified.header).to eq('alg' => 'RS256', 'kid' => 'k1', 'typ' => 'at+jwt')
    end
  end

  describe '#verify' do
    it 'returns the payload of a valid, correctly signed token' do
      decoded = verifier.verify(valid_token)
      expect(decoded).to include(payload)
      expect(decoded).to have_key('exp')
    end

    it 'raises JWT::VerificationError for a token signed by a different key' do
      evil_token = token_with(signer: OpenSSL::PKey::RSA.generate(2048))
      expect { verifier.verify(evil_token) }.to raise_error(JWT::VerificationError)
    end

    it 'raises JWT::IncorrectAlgorithm for a token signed with a different algorithm' do
      hmac_token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), 'x' * 32, 'HS256')
      expect { verifier.verify(hmac_token) }.to raise_error(JWT::IncorrectAlgorithm)
    end

    it 'raises JWT::DecodeError for a malformed token' do
      expect { verifier.verify('this.is.not.a.jwt') }.to raise_error(JWT::DecodeError)
    end

    it 'raises KeyFetchError if the key cannot be fetched' do
      stub_request(:get, key_url).to_return(status: 500)
      expect { verifier.verify(valid_token) }.to raise_error(described_class::KeyFetchError)
    end

    context 'expiration, not-before and leeway' do
      let(:now) { Time.now }

      around { |example| Timecop.freeze(now) { example.run } }

      it 'accepts a token that expired within the default 60-second leeway' do
        expect(verifier.verify(token_with(exp: now.to_i - 30))).to include('user_id' => 123)
      end

      it 'rejects a token that expired beyond the default leeway' do
        expect { verifier.verify(token_with(exp: now.to_i - 61)) }.to raise_error(JWT::ExpiredSignature)
      end

      it 'rejects a token that expired one second ago when leeway is 0' do
        strict = verifier_with(decode_options: { leeway: 0 })
        expect { strict.verify(token_with(exp: now.to_i - 1)) }.to raise_error(JWT::ExpiredSignature)
      end

      it 'accepts a token whose nbf is in the future but within leeway' do
        expect(verifier.verify(token_with(nbf: now.to_i + 30))).to include('user_id' => 123)
      end

      it 'rejects a token whose nbf is in the future beyond leeway' do
        expect { verifier.verify(token_with(nbf: now.to_i + 120)) }.to raise_error(JWT::ImmatureSignature)
      end
    end

    # ruby-jwt neither encodes such tokens nor, before 3.3.1, refuses them.
    context 'exp, nbf and iat that are not numbers' do
      let(:now) { Time.now.to_i }

      %w[exp nbf iat].each do |claim|
        ['tomorrow', '9999999999', '0', nil, true, [1], { 'a' => 1 }].each do |value|
          it "rejects #{claim}: #{value.inspect}" do
            token = TokenFactory.rs256_by_hand(payload.merge('exp' => now + 300, claim => value), key_pair)
            expect { verifier.verify(token) }.to raise_error(JWT::InvalidPayload, "#{claim} claim must be a number")
          end
        end

        it "rejects a #{claim} too large for a Float" do
          claims = JSON.generate(payload.merge('exp' => now + 300, claim => 'HUGE')).sub('"HUGE"', '1e400')
          token = TokenFactory.rs256_by_hand(claims, key_pair)
          expect { verifier.verify(token) }.to raise_error(JWT::InvalidPayload, "#{claim} claim must be a number")
        end
      end

      it 'accepts fractional numbers' do
        token = TokenFactory.rs256_by_hand(payload.merge('exp' => now + 300.5, 'nbf' => now - 0.5, 'iat' => now - 0.5),
                                           key_pair)
        expect(verifier.verify(token)).to include('user_id' => 123)
      end
    end

    context 'claim enforcement' do
      it 'rejects a token with no exp' do
        no_exp = JWT.encode({ 'user_id' => 1 }, key_pair, 'RS256')
        expect { verifier.verify(no_exp) }.to raise_error(JWT::MissingRequiredClaim, /exp/)
      end

      it 'lets required_claims be overridden through decode_options' do
        no_exp = JWT.encode({ 'user_id' => 1 }, key_pair, 'RS256')
        expect(verifier_with(decode_options: { required_claims: [] }).verify(no_exp)).to include('user_id' => 1)
      end

      it 'rejects an invalid leeway at boot' do
        expect { verifier_with(decode_options: { leeway: -1 }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /leeway/)
        expect { verifier_with(decode_options: { leeway: '60' }) }
          .to raise_error(RackJwtVerifier::ConfigurationError, /leeway/)
      end

      it 'rejects a token whose iss does not match the configured issuer' do
        expect { verifier_with(decode_options: { iss: 'expected-issuer' }).verify(token_with(iss: 'other-issuer')) }
          .to raise_error(JWT::InvalidIssuerError)
      end

      it 'rejects a token with no iss when an issuer is configured' do
        no_iss = JWT.encode({ 'user_id' => 1, 'exp' => Time.now.to_i + 300 }, key_pair, 'RS256')
        expect { verifier_with(decode_options: { iss: 'expected-issuer' }).verify(no_iss) }
          .to raise_error(JWT::InvalidIssuerError)
      end

      it 'accepts a token whose iss matches the configured issuer' do
        decoded = verifier_with(decode_options: { iss: 'expected-issuer' }).verify(token_with(iss: 'expected-issuer'))
        expect(decoded['iss']).to eq('expected-issuer')
      end

      it 'accepts any issuer when none is configured' do
        expect(verifier.verify(token_with(iss: 'whoever'))['iss']).to eq('whoever')
      end

      it 'rejects a token whose aud does not match the configured audience' do
        expect { verifier_with(decode_options: { aud: 'my-app' }).verify(token_with(aud: 'other-app')) }
          .to raise_error(JWT::InvalidAudError)
      end

      it 'accepts a token whose aud matches the configured audience' do
        decoded = verifier_with(decode_options: { aud: 'my-app' }).verify(token_with(aud: 'my-app'))
        expect(decoded['aud']).to eq('my-app')
      end

      it 'rejects a token whose sub does not match the configured subject' do
        expect { verifier_with(decode_options: { sub: 'user-1' }).verify(token_with(sub: 'user-2')) }
          .to raise_error(JWT::InvalidSubError)
      end

      it 'honours an explicit verify_iss: false alongside iss' do
        lenient = verifier_with(decode_options: { iss: 'expected-issuer', verify_iss: false })
        expect(lenient.verify(token_with(iss: 'other-issuer'))['iss']).to eq('other-issuer')
      end

      it 'keeps the RS256 default when other decode options are customised' do
        hmac_token = JWT.encode(payload.merge('exp' => Time.now.to_i + 300), 'x' * 32, 'HS256')
        expect { verifier_with(decode_options: { leeway: 10 }).verify(hmac_token) }
          .to raise_error(JWT::IncorrectAlgorithm)
      end
    end
  end

  # --- Replay protection ---

  describe 'replay_cache' do
    let(:store) { RackJwtVerifier::InProcessCache.new }
    let(:guarded) { described_class.new(public_key: public_key_pem, replay_cache: store) }

    def jti_token(jti = SecureRandom.uuid, **claims)
      token_with(jti: jti, **claims)
    end

    it 'is off by default: the same token verifies twice' do
      plain = described_class.new(public_key: public_key_pem)
      token = jti_token
      2.times { expect(plain.verify(token)).to include('user_id' => 123) }
    end

    it 'accepts a token the first time and rejects the same jti afterwards' do
      token = jti_token
      expect(guarded.verify(token)).to include('user_id' => 123)
      expect { guarded.verify(token) }.to raise_error(RackJwtVerifier::ReplayedTokenError, /already been used/)
      expect { guarded.verify(token) }.to raise_error(JWT::InvalidJtiError) # same class family: a 401
    end

    it 'treats distinct jtis independently' do
      expect(guarded.verify(jti_token('a'))).to include('user_id' => 123)
      expect(guarded.verify(jti_token('b'))).to include('user_id' => 123)
    end

    it 'requires a jti' do
      expect { guarded.verify(valid_token) }.to raise_error(JWT::InvalidJtiError, /Missing jti/)
    end

    it 'does not record the jti of a token that fails another check' do
      expired = jti_token('burned', exp: Time.now.to_i - 3600)
      expect { guarded.verify(expired) }.to raise_error(JWT::ExpiredSignature)
      expect(store.read(RackJwtVerifier::ReplayGuard.new(store).cache_key('burned'))).to be_nil
    end

    it 'remembers the jti until exp plus leeway, no longer' do
      now = Time.now
      Timecop.freeze(now) do
        expect(store).to receive(:write)
          .with(a_string_starting_with('rack_jwt_verifier:jti:'), 1, expires_in: 100 + 60, unless_exist: true)
          .and_call_original
        guarded.verify(jti_token(exp: now.to_i + 100))
      end
    end

    it 'hashes the jti so an attacker-chosen value cannot shape the cache key' do
      key = RackJwtVerifier::ReplayGuard.new(store).cache_key('x' * 10_000)
      expect(key).to match(/\Arack_jwt_verifier:jti:\h{64}\z/)
    end

    it 'uses a conditional write so a store that honours unless_exist closes the race' do
      racy = instance_double(RackJwtVerifier::InProcessCache, read: nil)
      allow(racy).to receive(:write).and_return(false) # "someone else wrote it first"
      v = described_class.new(public_key: public_key_pem, replay_cache: racy)
      expect { v.verify(jti_token) }.to raise_error(RackJwtVerifier::ReplayedTokenError)
    end

    it 'uses the cache_store when replay_cache is true' do
      v = described_class.new(public_key: public_key_pem, cache_store: store, replay_cache: true)
      token = jti_token
      v.verify(token)
      expect { v.verify(token) }.to raise_error(RackJwtVerifier::ReplayedTokenError)
      expect(store.size).to eq(1)
    end

    it 'fails closed when the store is unavailable' do
      broken = instance_double(RackJwtVerifier::InProcessCache, write: nil)
      allow(broken).to receive(:read).and_raise(IOError, 'redis down')
      v = described_class.new(public_key: public_key_pem, replay_cache: broken)
      expect { v.verify(jti_token) }.to raise_error(RackJwtVerifier::ReplayCacheError, /redis down/)
    end

    it 'rejects an unusable store at boot' do
      expect { described_class.new(public_key: public_key_pem, replay_cache: Object.new) }
        .to raise_error(RackJwtVerifier::ConfigurationError, /replay_cache must be true or a cache store/)
    end
  end
end

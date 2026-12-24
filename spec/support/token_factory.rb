# frozen_string_literal: true

require 'base64'
require 'json'
require 'jwt'
require 'openssl'
require 'securerandom'

# Signs test tokens with the usual claims (iss, sub, aud, iat, nbf, exp, jti +
# custom claims), with any key and algorithm ruby-jwt supports. Copy it into
# your own spec/support if you need one.
module TokenFactory
  module_function

  # @param key [String, OpenSSL::PKey::PKey] HMAC secret or private key.
  # @param algorithm [String] e.g. 'HS256', 'RS256', 'ES256'.
  # @param claims [Hash] claims to add or override (String or Symbol keys).
  # @param kid [String, nil] key id for the JOSE header.
  # @param typ [String, nil] token type for the JOSE header, e.g. 'at+jwt'.
  # @param expires_in [Integer] seconds until exp.
  # @return [String] the signed token.
  def sign(key:, algorithm:, claims: {}, kid: nil, typ: nil, expires_in: 300,
           iss: TEST_ISSUER, aud: TEST_AUDIENCE)
    now = Time.now.to_i
    payload = {
      'iss' => iss, 'sub' => 'user-1', 'aud' => aud,
      'iat' => now, 'nbf' => now, 'exp' => now + expires_in, 'jti' => SecureRandom.uuid
    }.merge(claims.transform_keys(&:to_s)).compact
    JWT.encode(payload, key, algorithm, { kid: kid, typ: typ }.compact)
  end

  # A token put together by hand, for what ruby-jwt refuses to encode.
  #
  # @param payload [Hash, String] claims, or the JSON text itself.
  # @param header [Hash] the complete JOSE header.
  # @yield [signing_input] returns the raw signature bytes.
  # @return [String] the signed token.
  def by_hand(payload, header)
    segments = [header, payload].map { |part| part.is_a?(String) ? part : JSON.generate(part) }
    signing_input = segments.map { |json| encode_segment(json) }.join('.')
    "#{signing_input}.#{encode_segment(yield(signing_input))}"
  end

  # An RS256 token put together by hand.
  def rs256_by_hand(payload, key, header = {})
    by_hand(payload, { 'alg' => 'RS256' }.merge(header)) { |input| key.sign('SHA256', input) }
  end

  def encode_segment(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end
end

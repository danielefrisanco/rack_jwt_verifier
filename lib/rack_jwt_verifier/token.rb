# frozen_string_literal: true

require_relative "scopes"

module RackJwtVerifier
  # A verified token as the application sees it: the claims, the JOSE header
  # and readers for the usual suspects. Holds what the middleware verified; it
  # verifies nothing itself. Get one with RackJwtVerifier.token(env).
  class Token
    # @return [Hash] the verified payload, with String keys.
    attr_reader :claims
    # @return [Hash] the verified JOSE header (`alg`, `kid`, `typ`, ...), with String keys.
    attr_reader :header

    def initialize(claims:, header: {})
      @claims = claims
      @header = header || {}
      freeze
    end

    # @return [String, nil] the `sub` claim.
    def subject
      claims["sub"]
    end

    # @return [String, nil] the client the token was issued to: `azp` (OpenID
    #   Connect) or else `client_id` (RFC 9068).
    def client_id
      claims["azp"] || claims["client_id"]
    end

    # @return [Array<String>] the granted scopes; empty when there are none.
    def scopes
      Scopes.from(claims)
    end

    # @return [Boolean] true when every given scope is granted.
    def scope?(*scopes)
      Scopes.include?(claims, *scopes)
    end

    # @return [String, nil] the `jti` claim.
    def jti
      claims["jti"]
    end

    # @return [String, Array<String>, nil] the `aud` claim, as the issuer wrote it.
    def audience
      claims["aud"]
    end

    # @return [String, nil] the `iss` claim.
    def issuer
      claims["iss"]
    end

    # @return [Time, nil] the `exp` claim; nil for a token without one (only
    #   possible when `exp` was removed from required_claims).
    def expires_at
      claims["exp"] && Time.at(claims["exp"])
    end

    def ==(other)
      other.is_a?(Token) && claims == other.claims && header == other.header
    end
    alias eql? ==

    def hash
      [self.class, claims, header].hash
    end
  end
end

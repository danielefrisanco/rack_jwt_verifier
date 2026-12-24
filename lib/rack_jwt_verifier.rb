# frozen_string_literal: true

# Entry point for the gem: `require "rack_jwt_verifier"` loads everything.
# (`require "rack-jwt-verifier"`, the gem's name, works too.)

require_relative "rack_jwt_verifier/version"
require_relative "rack_jwt_verifier/errors"
require_relative "rack_jwt_verifier/error_responder"
require_relative "rack_jwt_verifier/in_process_cache"
require_relative "rack_jwt_verifier/key_source"
require_relative "rack_jwt_verifier/replay_guard"
require_relative "rack_jwt_verifier/scopes"
require_relative "rack_jwt_verifier/token"
require_relative "rack_jwt_verifier/verifier"
require_relative "rack_jwt_verifier/middleware"

# Namespace for the gem: Middleware, Verifier, KeySource, Token, Scopes,
# ReplayGuard, ErrorResponder and InProcessCache. ControllerHelpers, for Rails,
# comes with `require "rack_jwt_verifier/rails"` only.
module RackJwtVerifier
  # The verified token of a request.
  #
  # Also works with an env that only holds a payload under the default key, as
  # a test of the application may set it up.
  #
  # @param env [Hash] the Rack environment.
  # @return [Token, nil] nil when the request carried no token, or was skipped.
  def self.token(env)
    env[Middleware::RACK_ENV_TOKEN_KEY] || begin
      claims = env[Middleware::RACK_ENV_PAYLOAD_KEY]
      claims && Token.new(claims: claims, header: env[Middleware::RACK_ENV_HEADER_KEY])
    end
  end
end

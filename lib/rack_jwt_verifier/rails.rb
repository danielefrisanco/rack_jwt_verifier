# frozen_string_literal: true

require_relative "../rack_jwt_verifier"

module RackJwtVerifier
  # The verified token in a Rails controller. Opt-in, twice: this file is not
  # loaded by `require "rack_jwt_verifier"`, and the module has to be included.
  #
  #   require "rack_jwt_verifier/rails"
  #
  #   class ApplicationController < ActionController::API
  #     include RackJwtVerifier::ControllerHelpers
  #   end
  #
  #   class InvoicesController < ApplicationController
  #     before_action -> { require_scope!("read:invoices") }
  #
  #     def index
  #       render json: Invoice.where(owner: current_token.subject)
  #     end
  #   end
  #
  # The methods are private, so they never become routable actions.
  module ControllerHelpers
    def self.included(controller)
      super
      controller.rescue_from(InsufficientScopeError) { |error| refuse_token(:insufficient_scope, error) }
      controller.rescue_from(MissingTokenError) { refuse_token(:missing_token, nil) }
    end

    private

    # @return [Token, nil] the token the middleware verified, if there was one.
    def current_token
      RackJwtVerifier.token(request.env)
    end

    # Lets the action go on only if the token grants every given scope. If not,
    # the client gets what the middleware's require_scopes would have sent: a
    # 403 insufficient_scope challenge, or a 401 if there is no token.
    #
    # It raises and the response is rendered from rescue_from, so nothing after
    # it runs, whether it is called from a before_action or inside an action.
    #
    # @param scopes [Array<String>] at least one scope.
    def require_scope!(*scopes)
      required = scopes.flatten.map(&:to_s)
      if required.empty? || required.any?(&:empty?)
        raise ArgumentError, "require_scope! needs at least one non-empty scope"
      end

      token = current_token
      raise MissingTokenError, "No verified token in this request" unless token

      missing = Scopes.missing(token.claims, required)
      raise InsufficientScopeError.new(required: required, missing: missing) unless missing.empty?
    end

    # Copies the Rack response onto the controller's.
    def refuse_token(reason, error)
      responder = request.env.fetch(Middleware::RACK_ENV_RESPONDER_KEY) { ErrorResponder.new }
      status, headers, body = responder.call(request.env, reason, error)

      self.response_body = nil # drop anything the action had already rendered
      self.status = status
      headers.each do |name, value|
        # Rails keeps the content type apart from the other headers.
        if name.casecmp?("content-type")
          self.content_type = value
        else
          response.set_header(name, value)
        end
      end
      self.response_body = body
    end
  end
end

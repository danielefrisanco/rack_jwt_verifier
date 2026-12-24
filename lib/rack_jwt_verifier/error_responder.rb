# frozen_string_literal: true

require "json"
require "uri"
require_relative "errors"

module RackJwtVerifier
  # Renders every refusal: status, body and the `WWW-Authenticate` challenge.
  # The middleware leaves its own instance in the Rack env, so that
  # ControllerHelpers answers exactly as the middleware would have.
  class ErrorResponder
    # Seconds a client is told to wait before retrying after a 503.
    RETRY_AFTER_SECONDS = 5

    # Status and default plain-text body for each way a request can be refused.
    # The reason symbol doubles as the `error` code in JSON bodies.
    RESPONSES = {
      missing_token: [401, "Unauthorized: Bearer token required."],
      invalid_token: [401, "Unauthorized: Invalid or expired JWT."],
      insufficient_scope: [403, "Forbidden: the token does not grant the required scope."],
      key_unavailable: [503, "Service Unavailable: could not fetch the token verification key."],
      replay_cache_unavailable: [503, "Service Unavailable: could not check the token for replay."]
    }.freeze

    # @param json_errors [Boolean] render bodies as JSON instead of plain text.
    # @param on_error [#call, nil] see Middleware's :on_error option.
    # @param resource_metadata [String, nil] see Middleware's :resource_metadata option.
    # @raise [ConfigurationError] if resource_metadata is not an absolute https:// URL.
    def initialize(json_errors: false, on_error: nil, resource_metadata: nil)
      @json_errors = json_errors
      @on_error = on_error
      @resource_metadata = validate_resource_metadata(resource_metadata)
    end

    # Builds the refusal for `reason`, letting an :on_error hook take over
    # first. Returning nil from the hook falls back to the default response.
    # @return [Array(Integer, Hash, #each)] a Rack response.
    def call(env, reason, error)
      custom = @on_error&.call(env, reason, error)
      return custom if custom

      status, default_text = RESPONSES.fetch(reason)
      description = error && sanitize_description(error.message)

      headers = {}
      headers["www-authenticate"] = challenge(reason, error, description) if [401, 403].include?(status)
      headers["retry-after"] = RETRY_AFTER_SECONDS.to_s if status == 503

      if @json_errors
        body = JSON.generate(error: reason, error_description: description || default_text)
        respond(status, body, "application/json", headers)
      else
        respond(status, default_text, "text/plain", headers)
      end
    end

    private

    # RFC 6750 §3: a request that carried no credentials at all gets the
    # challenge without an error code; otherwise the code and a description. An
    # insufficient_scope challenge also names the scopes required (§3.1). All
    # of them point to the resource metadata, if there is any (RFC 9728 §5.1).
    def challenge(reason, error, description)
      params = []
      unless reason == :missing_token
        params << ["error", reason == :insufficient_scope ? "insufficient_scope" : "invalid_token"]
        params << ["error_description", description] if description && !description.empty?
        params << ["scope", sanitize_description(error.required.join(" "))] if reason == :insufficient_scope
      end
      params << ["resource_metadata", @resource_metadata] if @resource_metadata
      return "Bearer" if params.empty?

      "Bearer #{params.map { |name, value| "#{name}=\"#{value}\"" }.join(', ')}"
    end

    # The value of a quoted-string: keep it to the characters RFC 6750 allows
    # inside one (printable ASCII minus `"` and `\`).
    def sanitize(value)
      value.to_s.gsub(/[^\x20-\x21\x23-\x5B\x5D-\x7E]/, "")
    end

    # A message can be of any length, so it is cut to a sane one. Not so the
    # resource_metadata URL, which would no longer be the same URL.
    def sanitize_description(message)
      sanitize(message)[0, 200]
    end

    def validate_resource_metadata(url)
      return nil if url.nil?

      uri = URI.parse(url.to_s)
      return sanitize(url).freeze if uri.is_a?(URI::HTTPS) && !uri.host.to_s.empty?

      raise ConfigurationError, "resource_metadata must be an absolute https:// URL (got #{url.inspect})"
    rescue URI::InvalidURIError
      raise ConfigurationError, "resource_metadata is not a valid URL: #{url.inspect}"
    end

    # Rack 3 requires lowercase header names; they are equally valid on Rack 2.
    def respond(status, body, content_type, extra_headers = {})
      headers = {
        "content-type" => content_type,
        "content-length" => body.bytesize.to_s
      }.merge(extra_headers)
      [status, headers, [body]]
    end
  end
end

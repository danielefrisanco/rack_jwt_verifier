# frozen_string_literal: true

require 'spec_helper'
require 'action_controller'
require 'rack_jwt_verifier/rails'

RSpec.describe RackJwtVerifier::ControllerHelpers do
  let(:performed) { [] }
  let(:key) { TestKeys.rsa(:issuer) }
  let(:options) do
    { public_key: key.public_key, decode_options: { iss: TEST_ISSUER, aud: TEST_AUDIENCE }, logger: NULL_LOGGER }
  end

  let(:controller) do
    log = performed
    Class.new(ActionController::API) do
      include RackJwtVerifier::ControllerHelpers

      before_action(only: :guarded) { require_scope!('read', 'write') }

      define_singleton_method(:name) { 'InvoicesController' }

      define_method(:guarded) do
        log << :guarded
        render plain: 'ok'
      end

      define_method(:inline) do
        require_scope!('admin')
        log << :inline
        render plain: 'ok'
      end

      define_method(:whoami) { render plain: current_token&.subject.inspect }
      define_method(:unscoped) { require_scope! }
    end
  end

  def token(scope = nil)
    TokenFactory.sign(key: key, algorithm: 'RS256', claims: { scope: scope })
  end

  def request(action, bearer = nil, extra = {})
    app = Rack::Lint.new(RackJwtVerifier::Middleware.new(controller.action(action), options.merge(extra)))
    Rack::MockRequest.new(app).get('/', bearer ? { 'HTTP_AUTHORIZATION' => "Bearer #{bearer}" } : {})
  end

  # Only what a client acts on; Rails adds headers of its own.
  def essentials(response)
    [response.status, response.headers['www-authenticate'], response.body, response.media_type]
  end

  describe '#current_token' do
    it 'is the verified token, or nil' do
      expect(request(:whoami, token).body).to eq('"user-1"')
      expect(request(:whoami).body).to eq('nil')
    end
  end

  describe '#require_scope!' do
    it 'lets a token with every scope through' do
      expect(request(:guarded, token('read write more')).status).to eq(200)
      expect(performed).to eq([:guarded])
    end

    teapot = lambda do |_env, reason, error|
      [418, { 'content-type' => 'text/plain' }, ["#{reason} #{error&.missing}"]]
    end
    [{}, { json_errors: true }, { resource_metadata: 'https://hub.test/.well-known/oauth-protected-resource' },
     { on_error: teapot }].each do |extra|
      it "answers exactly like the middleware's require_scopes with #{extra.keys.first || 'the defaults'}" do
        scopes = { require_scopes: %w[read write] }
        [token('read'), token, nil].each do |bearer|
          expect(essentials(request(:guarded, bearer, extra)))
            .to eq(essentials(request(:whoami, bearer, extra.merge(scopes))))
        end
        expect(performed).to be_empty
      end
    end

    it 'answers 403 with an insufficient_scope challenge' do
      response = request(:guarded, token('read'))
      expect(response.status).to eq(403)
      expect(response.headers['www-authenticate']).to eq(
        'Bearer error="insufficient_scope", error_description="Token lacks required scope(s): write", ' \
        'scope="read write"'
      )
    end

    it 'answers 401 with a bare challenge when there is no token' do
      response = request(:guarded)
      expect(response.status).to eq(401)
      expect(response.headers['www-authenticate']).to eq('Bearer')
    end

    it 'stops the action when called from inside it' do
      expect(request(:inline, token('read')).status).to eq(403)
      expect(performed).to be_empty
    end

    it 'refuses to be called without a scope, which would let everything through' do
      expect { request(:unscoped, token('read')) }.to raise_error(ArgumentError, /at least one non-empty scope/)
    end
  end

  it 'adds no routable actions' do
    expect(controller.action_methods).to contain_exactly('guarded', 'inline', 'whoami', 'unscoped')
  end

  it 'is not loaded, nor is Rails, by requiring the gem' do
    lib = File.expand_path('../../lib', __dir__)
    script = 'require "rack_jwt_verifier"; ' \
             'print defined?(RackJwtVerifier::ControllerHelpers).inspect, defined?(ActionController).inspect'
    output = IO.popen([RbConfig.ruby, '-I', lib, '-e', script], err: %i[child out], &:read)
    expect(output).to eq('nilnil')
  end
end

# frozen_string_literal: true

require 'spec_helper'

RSpec.describe RackJwtVerifier::Token do
  let(:claims) do
    { 'iss' => 'https://hub.test', 'sub' => 'user-1', 'aud' => ['https://hub.test/api'], 'azp' => 'client-1',
      'scope' => 'read write', 'jti' => 'j-1', 'exp' => 1_800_000_000 }
  end
  let(:token) { described_class.new(claims: claims, header: { 'typ' => 'at+jwt' }) }

  it 'reads the standard claims' do
    expect(token).to have_attributes(
      claims: claims, header: { 'typ' => 'at+jwt' }, subject: 'user-1', client_id: 'client-1', jti: 'j-1',
      audience: ['https://hub.test/api'], issuer: 'https://hub.test', expires_at: Time.at(1_800_000_000),
      scopes: %w[read write]
    )
  end

  it 'answers scope? for one or several scopes' do
    expect(token.scope?('read')).to be(true)
    expect(token.scope?('read', 'write')).to be(true)
    expect(token.scope?('read', 'admin')).to be(false)
  end

  it 'falls back to client_id when there is no azp' do
    claims.delete('azp')
    expect(token.client_id).to be_nil
    claims['client_id'] = 'client-2'
    expect(token.client_id).to eq('client-2')
  end

  it 'answers nil, or no scopes, for claims the token does not have' do
    empty = described_class.new(claims: {})
    expect(empty).to have_attributes(header: {}, subject: nil, client_id: nil, jti: nil, audience: nil, issuer: nil,
                                     expires_at: nil, scopes: [])
  end

  it 'is a value: equal when claims and header are' do
    same = described_class.new(claims: claims.dup, header: { 'typ' => 'at+jwt' })
    expect(token).to eq(same)
    expect({ token => 1 }[same]).to eq(1)
    expect(token).not_to eq(described_class.new(claims: claims))
  end

  describe 'RackJwtVerifier.token' do
    it 'is nil for a request without a verified token' do
      expect(RackJwtVerifier.token({})).to be_nil
    end

    it 'can be built from a payload alone, as an application test may set it up' do
      token = RackJwtVerifier.token('rack_jwt_verifier.payload' => claims)
      expect(token).to have_attributes(subject: 'user-1', header: {})
    end
  end
end

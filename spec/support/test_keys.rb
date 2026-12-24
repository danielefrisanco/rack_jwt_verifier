# frozen_string_literal: true

require 'openssl'

# RSA keys by name, generated once per run: generating one takes long enough to
# dominate the suite if every example does it.
module TestKeys
  @keys = {}

  def self.rsa(name)
    @keys[name] ||= OpenSSL::PKey::RSA.generate(2048)
  end
end

# frozen_string_literal: true

source "https://rubygems.org"

# Runtime dependencies live in the gemspec.
gemspec

group :development, :test do
  # Only for spec/rack_jwt_verifier/rails_spec.rb; the gem itself never loads it.
  gem "actionpack", ">= 7.0", require: false
  # An HMAC issuer for the round-trip specs (spec/rack_jwt_verifier/interop_spec.rb).
  # 0.2.2 is the first release that allows ruby-jwt 3.
  gem "jwt_auth_client", "~> 0.2", ">= 0.2.2"
  gem "rack-test", "~> 2.1"
  gem "rake", "~> 13.0"
  gem "rspec", "~> 3.12"
  gem "rubocop", "~> 1.60", require: false
  gem "timecop", "~> 0.9"
  gem "webmock", "~> 3.18"
end

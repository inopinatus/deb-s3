# -*- encoding : utf-8 -*-
require File.expand_path('../../../spec_helper', __FILE__)
require "open3"
require "tmpdir"
require "deb/s3/kms"

describe Deb::S3::Kms do
  def gpg_available?
    system("gpg", "--version", out: File::NULL, err: File::NULL)
  end

  def gpg(homedir, *args, stdin: nil)
    cmd = ["gpg", "--batch", "--yes", "--no-default-keyring", "--homedir", homedir, *args]
    Open3.capture3(*cmd, stdin_data: stdin)
  end

  def kms_test_enabled?
    ENV["RUN_KMS_TESTS"] == "1"
  end

  def kms_arn
    ENV["KMS_ARN"] or raise "ARN not supplied."
  end

  it "signs with KMS and verifies with gpg" do
    skip "set RUN_KMS_TESTS=1 and supply KMS_ARN=arn:aws:kms:... for KMS integration tests" unless kms_test_enabled?
    skip "you need gpg for this" unless gpg_available?

    signer = Deb::S3::Kms.new(kms_arn)
    public_key = signer.public_key_armor
    data = "-- deb-s3 kms signature test\n".b
    signature = signer.sign_detached(data)
    cleartext = signer.sign_cleartext(data)

    Dir.mktmpdir("deb-s3-gpg") do |homedir|
      stdout, stderr, status = gpg(homedir, "--import", stdin: public_key)
      _(status.success?).must_equal true, "gpg import failed: #{stderr}\n#{stdout}"

      data_path = File.join(homedir, "plain.txt")
      sig_path = File.join(homedir, "plain.gpg")
      cleartext_path = File.join(homedir, "signed_cleartext")
      File.binwrite(data_path, data)
      File.write(sig_path, signature)
      File.write(cleartext_path, cleartext)

      stdout, stderr, status = gpg(homedir, "--verify", sig_path, data_path)
      _(status.success?).must_equal true, "gpg verify failed: #{stderr}\n#{stdout}"

      stdout, stderr, status = gpg(homedir, "--verify", cleartext_path)
      _(status.success?).must_equal true, "gpg cleartext verify failed: #{stderr}\n#{stdout}"
    end
  end
end

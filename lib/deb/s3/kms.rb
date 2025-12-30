# -*- encoding : utf-8 -*-
require "aws-sdk-kms"
require "base64"
require "digest/sha1"
require "digest/sha2"
require "openssl"

module Deb
  module S3
    class Kms
      Algos = {
        "RSASSA_PKCS1_V1_5_SHA_256" => { name: "SHA256", id: 8, digest: Digest::SHA256 },
        "RSASSA_PKCS1_V1_5_SHA_384" => { name: "SHA384", id: 9, digest: Digest::SHA384 },
        "RSASSA_PKCS1_V1_5_SHA_512" => { name: "SHA512", id: 10, digest: Digest::SHA512 },
      }.freeze

      def self.settings
        Hash(@settings).dup
      end

      def self.configure(options)
        @settings = {}
        @settings[:region] = options[:s3_region] if options[:s3_region]
        @settings[:http_proxy] = options[:proxy_uri] if options[:proxy_uri]
        %i(access_key_id access_key_id session_token).each do |opt|
          @settings[opt] = options[opt] if options.opt
        end
        @settings.freeze
      end

      def initialize(key_arn) #, credentials: {}, region: nil, proxy_uri: nil)
        @key_arn = key_arn
        settings = self.class.settings
        region = String(@key_arn.split(":")[3])
        settings[:region] = region unless region.empty?

        @client = Aws::KMS::Client.new(settings)
      end

      def sign_cleartext(text)
        signature_packet = signature_packet_for(text, signature_type: 0x01, canonicalize: true)
        signature_armor = Deb::S3::Pgp.armor("PGP SIGNATURE", signature_packet)
        Deb::S3::Pgp.cleartext_message(text, signature_armor, key_info[:hash_name])
      end

      def sign_detached(data)
        signature_packet = signature_packet_for(data, signature_type: 0x00, canonicalize: false)
        Deb::S3::Pgp.armor("PGP SIGNATURE", signature_packet)
      end

      def public_key_armor(user_id: nil)
        user_id ||= default_user_id
        key_packet = Deb::S3::Pgp.packet(6, key_info[:public_key_packet_body])
        uid_packet = Deb::S3::Pgp.packet(13, user_id)
        sig_packet = user_id_signature_packet(user_id)
        Deb::S3::Pgp.armor("PGP PUBLIC KEY BLOCK", key_packet + uid_packet + sig_packet)
      end

      private

      def default_user_id
        @key_arn.to_s
      end

      def key_metadata
        @key_metadata ||= @client.describe_key(key_id: @key_arn).key_metadata
      end

      def public_key_response
        @public_key_response ||= @client.get_public_key(key_id: @key_arn)
      end

      def key_info
        return @key_info if @key_info

        key = OpenSSL::PKey.read(public_key_response.public_key)
        creation_time = key_metadata.creation_date.to_i
        signing_algorithms = public_key_response.signing_algorithms || []

        if key.is_a?(OpenSSL::PKey::RSA)
          key_type = :rsa
          pgp_public_key_algorithm = 1
          key_material = Deb::S3::Pgp.mpi_from_bn(key.n) + Deb::S3::Pgp.mpi_from_bn(key.e)
          signing_algorithm = select_signing_algorithm(signing_algorithms)
        else
          raise "Unsupported KMS key type for signing; only RSA keys are supported."
        end

        hash_info = Algos[signing_algorithm]
        raise "Unsupported KMS signing algorithm: #{signing_algorithm}" unless hash_info

        key_packet_body = [4].pack("C") + [creation_time].pack("N") + [pgp_public_key_algorithm].pack("C") + key_material
        fingerprint = Deb::S3::Pgp.fingerprint_v4(key_packet_body)
        key_id = Deb::S3::Pgp.key_id_from_fingerprint(fingerprint)

        @key_info = {
          key_type: key_type,
          pgp_public_key_algorithm: pgp_public_key_algorithm,
          public_key_packet_body: key_packet_body,
          fingerprint: fingerprint,
          key_id: key_id,
          hash_name: hash_info[:name],
          pgp_hash_algorithm: hash_info[:id],
          digest_class: hash_info[:digest],
          kms_signing_algorithm: signing_algorithm,
        }
      end

      def select_signing_algorithm(algorithms)
        candidates = [
          "RSASSA_PKCS1_V1_5_SHA_256",
          "RSASSA_PKCS1_V1_5_SHA_384",
          "RSASSA_PKCS1_V1_5_SHA_512",
        ]
        if algorithms.any?
          selected = candidates.find { |candidate| algorithms.include?(candidate) }
          raise "KMS key does not support RSASSA_PKCS1_V1_5 signing algorithms." unless selected
          selected
        else
          candidates.first
        end
      end

      def signature_packet_for(data, signature_type:, canonicalize:)
        to_sign = canonicalize ? Deb::S3::Pgp.canonicalize_text(data) : data
        signed_at = Time.now.to_i
        hashed_subpackets = [
          Deb::S3::Pgp.subpacket(2, [signed_at].pack("N")),
          Deb::S3::Pgp.subpacket(33, "\x04" + key_info[:fingerprint]),
        ]
        unhashed_subpackets = [
          Deb::S3::Pgp.subpacket(16, key_info[:key_id]),
        ]
        signature_data = signature_data_for(signature_type, hashed_subpackets)
        digest = compute_digest(to_sign, signature_data)
        signature = kms_sign(digest)
        signature_mpis = signature_mpis_for(signature)
        Deb::S3::Pgp.packet(2, signature_packet_body(signature_type, hashed_subpackets, unhashed_subpackets, digest[0, 2], signature_mpis))
      end

      def user_id_signature_packet(user_id)
        signed_at = key_metadata.creation_date.to_i
        hashed_subpackets = [
          Deb::S3::Pgp.subpacket(2, [signed_at].pack("N")),
          Deb::S3::Pgp.subpacket(27, "\x03"),
          Deb::S3::Pgp.subpacket(33, "\x04" + key_info[:fingerprint]),
        ]
        unhashed_subpackets = [
          Deb::S3::Pgp.subpacket(16, key_info[:key_id]),
        ]
        signature_type = 0x13
        data = key_binding_data(user_id)
        signature_data = signature_data_for(signature_type, hashed_subpackets)
        digest = compute_digest(data, signature_data)
        signature = kms_sign(digest)
        signature_mpis = signature_mpis_for(signature)
        Deb::S3::Pgp.packet(2, signature_packet_body(signature_type, hashed_subpackets, unhashed_subpackets, digest[0, 2], signature_mpis))
      end

      def key_binding_data(user_id)
        key_body = key_info[:public_key_packet_body]
        "\x99".b + [key_body.bytesize].pack("n") + key_body + "\xB4".b + [user_id.bytesize].pack("N") + user_id
      end

      def signature_data_for(signature_type, hashed_subpackets)
        hashed = hashed_subpackets.join
        [4, signature_type, key_info[:pgp_public_key_algorithm], key_info[:pgp_hash_algorithm]].pack("C4") +
          [hashed.bytesize].pack("n") + hashed
      end

      def signature_packet_body(signature_type, hashed_subpackets, unhashed_subpackets, left16, signature_mpis)
        hashed = hashed_subpackets.join
        unhashed = unhashed_subpackets.join
        header = [4, signature_type, key_info[:pgp_public_key_algorithm], key_info[:pgp_hash_algorithm]].pack("C4")
        header << [hashed.bytesize].pack("n") << hashed
        header << [unhashed.bytesize].pack("n") << unhashed
        header << left16 << signature_mpis
        header
      end

      def compute_digest(data, signature_data)
        digest = key_info[:digest_class].new
        digest.update(data)
        digest.update(signature_data)
        digest.update([4, 0xFF, signature_data.bytesize].pack("CCN"))
        digest.digest
      end

      def kms_sign(digest)
        @client.sign(
          key_id: @key_arn,
          message: digest,
          message_type: "DIGEST",
          signing_algorithm: key_info[:kms_signing_algorithm],
        ).signature
      end

      def signature_mpis_for(signature)
        Deb::S3::Pgp.mpi_from_bytes(signature)
      end
    end

    module Pgp
      module_function

      def encode_length(length)
        if length < 192
          [length].pack("C")
        elsif length < 8384
          length -= 192
          [((length >> 8) & 0xff) + 192, length & 0xff].pack("C2")
        else
          [255, length].pack("CN")
        end
      end

      def packet(tag, body)
        [0xC0 | tag].pack("C") + encode_length(body.bytesize) + body
      end

      def mpi_from_bytes(bytes)
        bytes = bytes.sub(/\A\0+/, "")
        bits = bytes.empty? ? 0 : (bytes.getbyte(0).bit_length + (bytes.bytesize - 1) * 8)
        [bits].pack("n") + bytes
      end

      def mpi_from_bn(bn)
        mpi_from_bytes(bn.to_s(2))
      end

      def fingerprint_v4(key_packet_body)
        Digest::SHA1.digest("\x99".b + [key_packet_body.bytesize].pack("n") + key_packet_body)
      end

      def key_id_from_fingerprint(fingerprint)
        fingerprint[-8, 8]
      end

      def normalize_line_endings(text)
        text.gsub(/\r\n?/, "\n")
      end

      def canonicalize_text(text)
        normalized = normalize_line_endings(text)
        lines = normalized.split("\n", -1)
        lines.pop if lines.last == ""
        lines.map! { |line| line.sub(/[ \t]+$/, "") }
        lines.join("\r\n")
      end

      def dash_escape(text)
        normalized = normalize_line_endings(text)
        lines = normalized.split("\n", -1)
        lines.map! { |line| line.start_with?("-") ? "- #{line}" : line }
        lines.join("\n")
      end

      def cleartext_message(text, signature_armor, hash_name)
        escaped = dash_escape(text)
        escaped << "\n" unless escaped.end_with?("\n")
        "-----BEGIN PGP SIGNED MESSAGE-----\n" \
          "Hash: #{hash_name}\n\n" \
          "#{escaped}" \
          "#{signature_armor}"
      end

      def subpacket(type, data)
        body = [type].pack("C") + data
        encode_length(body.bytesize) + body
      end

      def crc24(data)
        crc = 0xB704CE
        data.each_byte do |byte|
          crc ^= (byte << 16)
          8.times do
            crc <<= 1
            crc ^= 0x1864CFB if (crc & 0x1000000) != 0
          end
        end
        crc & 0xFFFFFF
      end

      def armor(type, data, headers: [])
        normalized_type = type.start_with?("PGP ") ? type : "PGP #{type}"
        header_lines = headers.map { |k, v| "#{k}: #{v}" }
        body = Base64.strict_encode64(data).scan(/.{1,64}/).join("\n")
        crc = crc24(data)
        crc_bytes = [crc].pack("N")[1, 3]
        crc_b64 = Base64.strict_encode64(crc_bytes)

        output = +"-----BEGIN #{normalized_type}-----\n"
        header_lines.each { |line| output << line << "\n" }
        output << "\n"
        output << body << "\n"
        output << "=" << crc_b64 << "\n"
        output << "-----END #{normalized_type}-----\n"
        output
      end
    end
  end
end

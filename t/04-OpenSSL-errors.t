use Test::More;
use CBOR::XS;
use MIME::Base64 qw(encode_base64 encode_base64url decode_base64url);
use Net::SSLeay;
use strict;

use Authen::WebAuthn;

use lib ".";
require 't/certs.pl';

# A certificate that does not parse leaves errors in OpenSSL's queue, which
# every OpenSSL user in the thread shares: the next TLS read there can find
# them and fail. Each refusal below must leave the queue empty.

$Authen::WebAuthn::SSLeayChainVerifier::verification_time = 1698765432;

my $webauthn = Authen::WebAuthn->new(
    origin => "http://localhost:5000",
    rp_id  => "localhost",
);

my %packed_attestation_response = (
    challenge_b64 =>
"8LBCiOY3q1cBZHFAWtS4AZZChzGphy67lK7I70zKi4yC7pgrQ2Pch7nAjLk1wq9greshIAsW2AjibhXjjI0TmQ",
    requested_uv         => 0,
    client_data_json_b64 =>
"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiOExCQ2lPWTNxMWNCWkhGQVd0UzRBWlpDaHpHcGh5NjdsSzdJNzB6S2k0eUM3cGdyUTJQY2g3bkFqTGsxd3E5Z3Jlc2hJQXNXMkFqaWJoWGpqSTBUbVEiLCJvcmlnaW4iOiJodHRwOi8vbG9jYWxob3N0OjUwMDAiLCJjcm9zc09yaWdpbiI6ZmFsc2V9",
    attestation_object_b64 =>
"o2NmbXRmcGFja2VkZ2F0dFN0bXSjY2FsZyZjc2lnWEcwRQIhAOfrFlQpbavT6dJeTDJSCDzYSYPjBDHli2-syT2c1IiKAiAx5gQ2z5cHjdQX-jEHTb7JcjfQoVSW8fXszF5ihSgeOGN4NWOBWQLBMIICvTCCAaWgAwIBAgIEKudiYzANBgkqhkiG9w0BAQsFADAuMSwwKgYDVQQDEyNZdWJpY28gVTJGIFJvb3QgQ0EgU2VyaWFsIDQ1NzIwMDYzMTAgFw0xNDA4MDEwMDAwMDBaGA8yMDUwMDkwNDAwMDAwMFowbjELMAkGA1UEBhMCU0UxEjAQBgNVBAoMCVl1YmljbyBBQjEiMCAGA1UECwwZQXV0aGVudGljYXRvciBBdHRlc3RhdGlvbjEnMCUGA1UEAwweWXViaWNvIFUyRiBFRSBTZXJpYWwgNzE5ODA3MDc1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKgOGXmBD2Z4R_xCqJVRXhL8Jr45rHjsyFykhb1USGozZENOZ3cdovf5Ke8fj2rxi5tJGn_VnW4_6iQzKdIaeP6NsMGowIgYJKwYBBAGCxAoCBBUxLjMuNi4xLjQuMS40MTQ4Mi4xLjEwEwYLKwYBBAGC5RwCAQEEBAMCBDAwIQYLKwYBBAGC5RwBAQQEEgQQbUS6m_bsLkm5MAyP6SDLczAMBgNVHRMBAf8EAjAAMA0GCSqGSIb3DQEBCwUAA4IBAQByV9A83MPhFWmEkNb4DvlbUwcjc9nmRzJjKxHc3HeK7GvVkm0H4XucVDB4jeMvTke0WHb_jFUiApvpOHh5VyMx5ydwFoKKcRs5x0_WwSWL0eTZ5WbVcHkDR9pSNcA_D_5AsUKOBcbpF5nkdVRxaQHuuIuwV4k1iK2IqtMNcU8vL6w21U261xCcWwJ6sMq4zzVO8QCKCQhsoIaWrwz828GDmPzfAjFsJiLJXuYivdHACkeJ5KHMt0mjVLpfJ2BCML7_rgbmvwL7wBW80VHfNdcKmKjkLcpEiPzwcQQhiN_qHV90t-p4iyr5xRSpurlP5zic2hlRkLKxMH2_kRjhqSn4aGF1dGhEYXRhWMRJlg3liA6MaHQ0Fw9kdmBbj-SuuaKGMseZXPO6gx2XY0UAAAA0bUS6m_bsLkm5MAyP6SDLcwBAsyGQPDZRUYdb4m3rdWeyPaIMYlbmydGp1TP_33vE_lqJ3PHNyTd0iKsnKr5WjnCcBzcesZrDEfB_RBLFzU3k46UBAgMmIAEhWCBAX_i3O3DvBnkGq_uLNk_PeAX5WwO_MIxBp0mhX6Lw7yJYIOW-1-Fch829McWvRUYAHTWZTx5IycKSGECL1UzUaK_8",
);

# A truncated DER sequence
my $bad_der = "\x30\x03\x02\x01\x01";
my $bad_pem =
    "-----BEGIN CERTIFICATE-----\n"
  . encode_base64($bad_der)
  . "-----END CERTIFICATE-----\n";

sub with_x5c {
    my ($x5c) = @_;
    my $object = decode_cbor(
        decode_base64url( $packed_attestation_response{attestation_object_b64} )
    );
    $object->{attStmt}{x5c} = $x5c;
    return (
        %packed_attestation_response,
        attestation_object_b64 =>
          encode_base64url( CBOR::XS->new->text_keys(1)->encode($object) ),
    );
}

subtest "An attestation certificate that does not parse" => sub {
    Net::SSLeay::ERR_clear_error();
    eval {
        $webauthn->validate_registration( with_x5c( [$bad_der] ),
            trust_anchors => [$main::yubico_u2f_root] );
    };
    like( $@, qr/Failed to validate attestation/, "Registration is refused" );
    is( Net::SSLeay::ERR_peek_error(), 0, "OpenSSL's error queue is empty" );
};

subtest "A trust anchor that does not parse" => sub {
    Net::SSLeay::ERR_clear_error();
    eval {
        $webauthn->validate_registration( %packed_attestation_response,
            trust_anchors => [$bad_pem] );
    };
    like( $@, qr/Could not parse certificate/, "Registration is refused" );
    is( Net::SSLeay::ERR_peek_error(), 0, "OpenSSL's error queue is empty" );
};

subtest "A trust anchor that does not parse, before one that matches" => sub {
    Net::SSLeay::ERR_clear_error();
    my $reg = eval {
        $webauthn->validate_registration( %packed_attestation_response,
            trust_anchors => [ $bad_pem, $main::yubico_cert ] );
    };
    ok( $reg, "Registration succeeds" ) or diag($@);
    is( Net::SSLeay::ERR_peek_error(), 0, "OpenSSL's error queue is empty" );
};

subtest "The chain verifier, given a certificate that does not parse" => sub {
    Net::SSLeay::ERR_clear_error();
    my $result = eval {
        Authen::WebAuthn::SSLeayChainVerifier::verify_chain(
            [$main::yubico_u2f_root], $bad_der, [] );
    };
    ok( !( $result && $result->{result} ), "Verification fails" );
    is( Net::SSLeay::ERR_peek_error(), 0, "OpenSSL's error queue is empty" );
};

done_testing();

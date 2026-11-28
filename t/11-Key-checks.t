use Test::More;
use MIME::Base64 qw(encode_base64url);
use CBOR::XS;
use Crypt::PK::RSA;
use strict;

use Authen::WebAuthn;
use Authen::WebAuthn::Test;

my $rp = Authen::WebAuthn->new(
    origin => "http://auth.example.com",
    rp_id  => "auth.example.com",
);

my $ecdsa_key = <<ENDKEY;
-----BEGIN EC PRIVATE KEY-----
MIIBUQIBAQQgWEGujn2kkOVckTIKhIJDSqH99bxydPGloXvbeaq9swiggeMwgeAC
AQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////
MEQEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57Pr
vVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwRBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLesz
oPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////
AAAAAP//////////vOb6racXnoTzucrC/GMlUQIBAaFEA0IABM/oQXEUzjPwEhM4
gWmIbCuOXc4Ja8jPDKxbQaZckal7/9a693/nkf7flk1S9AV2tjrtJPF6kg8TCGbF
KoeD9Wc=
-----END EC PRIVATE KEY-----
ENDKEY

my $authenticator = Authen::WebAuthn::Test->new(
    origin        => "http://auth.example.com",
    rp_id         => "auth.example.com",
    credential_id => "lZYltP9MtoRNuXK8f8tWf",
    aaguid        => "00000000-0000-0000-0000-000000000000",
    key           => $ecdsa_key,
);

sub register {
    my ($override) = @_;

    my $credential = $authenticator->get_credential_response(
        { request => { challenge => "abc" } }, $override );

    return eval {
        $rp->validate_registration(
            challenge_b64        => "abc",
            client_data_json_b64 =>
              encode_base64url( $credential->{response}->{clientDataJSON} ),
            attestation_object_b64 => encode_base64url(
                $credential->{response}->{attestationObject}
            ),
        );
    };
}

sub with_key {
    my ($cose) = @_;
    return {
        response => {
            attestationObject => {
                authData => {
                    attestedCredentialData =>
                      { credentialPublicKey => $cose }
                }
            }
        }
    };
}

sub rsa_key {
    my ($bytes) = @_;
    my $key = Crypt::PK::RSA->new;
    $key->generate_key( $bytes, 65537 );
    return Authen::WebAuthn::Test->new(
        origin => "http://auth.example.com",
        key    => $key->export_key_pem("private"),
    )->encode_cosekey;
}

ok( register(), "A valid ES256 key is accepted" );

ok(
    !register(
        with_key(
            CBOR::XS::encode_cbor CBOR::XS::as_map [
                1  => 2,
                3  => -7,
                -1 => 1,
                -2 => "\x01" x 32,
                -3 => "\x02" x 32,
            ]
        )
    ),
    "A point that is not on the curve is refused"
);
like( $@, qr/Invalid credential public key/, "With the expected message" );

ok(
    !register(
        with_key(
            CBOR::XS::encode_cbor CBOR::XS::as_map [
                1  => 1,
                3  => -7,
                -1 => 1,
                -2 => "\x01" x 32,
                -3 => "\x02" x 32,
            ]
        )
    ),
    "An OKP key claiming ES256 is refused"
);
like( $@, qr/Key type 1 cannot be used with algorithm -7/,
    "With the expected message" );

ok( register( with_key( rsa_key(256) ) ),
    "A 2048 bit RSA key is accepted" );

ok( !register( with_key( rsa_key(128) ) ),
    "A 1024 bit RSA key is refused" );
like( $@, qr/RSA key of 1024 bits is too short \(min: 2048\)/,
    "With the expected message" );

ok(
    !register(
        with_key(
            CBOR::XS::encode_cbor CBOR::XS::as_map [
                1  => 3,
                3  => -257,
                -1 => "\x01" . ( "\xff" x 255 ),
                -2 => "\x01\x00\x01",
            ]
        )
    ),
    "A 2041 bit RSA key is refused"
);
like( $@, qr/RSA key of 2041 bits is too short \(min: 2048\)/,
    "With the expected message" );

ok(
    !register(
        with_key(
            CBOR::XS::encode_cbor CBOR::XS::as_map [
                1  => 3,
                3  => -257,
                -1 => "\x80" . ( "\x00" x 255 ),
                -2 => "\x01\x00\x01",
            ]
        )
    ),
    "An RSA key with an even modulus is refused"
);
like( $@, qr/RSA key modulus must be odd/, "With the expected message" );

for my $case (
    [ "e = 0", "\x00" ],
    [ "e = 1", "\x01" ],
    [ "e = 2", "\x02" ],
  )
{
    my ( $label, $exp ) = @$case;
    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => 3,
                    3  => -257,
                    -1 => "\xff" x 256,
                    -2 => $exp,
                ]
            )
        ),
        "An RSA key with $label is refused"
    );
    like( $@, qr/RSA key exponent must be odd and at least 3/,
        "With the expected message" );
}

# A lookup of an algorithm a client names must not add it to the table of
# supported algorithms
subtest "Unknown algorithms stay unknown" => sub {
    my $unknown = CBOR::XS::encode_cbor CBOR::XS::as_map [
        1  => 2,
        3  => -4242,
        -1 => 1,
        -2 => "\x01" x 32,
        -3 => "\x02" x 32,
    ];
    my $unsupported = sub {
        eval { Authen::WebAuthn::getPubKeyVerifier($unknown) };
        return $@;
    };
    like( $unsupported->(), qr/^Unsupported algorithm -4242/, "Before" );

    my $self_attested = Authen::WebAuthn::Test->new(
        origin             => "http://auth.example.com",
        rp_id              => "auth.example.com",
        credential_id      => "self-attested",
        aaguid             => "00000000-0000-0000-0000-000000000000",
        key                => $ecdsa_key,
        attestation_format => "packed",
    );
    my $credential = $self_attested->get_credential_response(
        { request => { challenge => "abc" } },
        {
            response => {
                attestationObject =>
                  { attStmt => { alg => -4242, sig => "x" } }
            }
        }
    );
    ok(
        !eval {
            $rp->validate_registration(
                challenge_b64        => "abc",
                client_data_json_b64 =>
                  encode_base64url( $credential->{response}->{clientDataJSON} ),
                attestation_object_b64 => encode_base64url(
                    $credential->{response}->{attestationObject}
                ),
            );
        },
        "Self attestation naming an unknown algorithm is refused"
    );
    like( $@, qr/Unknown key type in attestation data: -4242/,
        "... with the expected message" );
    like( $unsupported->(), qr/^Unsupported algorithm -4242/, "After" );

    ok( !eval { Authen::WebAuthn::getCoseAlgAndLength($unknown) },
        "Its algorithm and length are refused" );
    like( $@, qr/^Unsupported algorithm -4242/, "... as unsupported" );
    like( $unsupported->(), qr/^Unsupported algorithm -4242/,
        "... and it is still unknown" );
};

subtest "An EC2 key without a curve" => sub {
    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => 2,
                    3  => -7,
                    -2 => "\x01" x 32,
                    -3 => "\x02" x 32,
                ]
            )
        ),
        "Refused"
    );
    like( $@, qr/Unsupported curve \(none\)/, "... with the expected message" );
    is_deeply( \@warnings, [], "... and no warnings" );
};

subtest "CBOR type confusion in credential public keys" => sub {
    my $valid_rsa = CBOR::XS::decode_cbor( rsa_key(256) );
    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => 3,
                    3  => -257,
                    -1 => $valid_rsa->{-1},
                    -2 => 65537,
                ]
            )
        ),
        "An RSA exponent given as a CBOR integer is refused"
    );
    like( $@, qr/RSA key exponent is not a byte string/,
        "... with the expected message" );

    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => 3,
                    3  => CBOR::XS::as_text("-257"),
                    -1 => $valid_rsa->{-1},
                    -2 => $valid_rsa->{-2},
                ]
            )
        ),
        "An algorithm given as a CBOR text string is refused"
    );
    like( $@, qr/Unsupported algorithm -257/, "... with the expected message" );

    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => CBOR::XS::as_text("3"),
                    3  => -257,
                    -1 => $valid_rsa->{-1},
                    -2 => $valid_rsa->{-2},
                ]
            )
        ),
        "A key type given as a CBOR text string is refused"
    );
    like( $@, qr/Key type 3 cannot be used with algorithm -257/,
        "... with the expected message" );

    my $valid_ec = CBOR::XS::decode_cbor( $authenticator->encode_cosekey );
    ok(
        !register(
            with_key(
                CBOR::XS::encode_cbor CBOR::XS::as_map [
                    1  => 2,
                    3  => -7,
                    -1 => CBOR::XS::as_text("1"),
                    -2 => $valid_ec->{-2},
                    -3 => $valid_ec->{-3},
                ]
            )
        ),
        "A curve given as a CBOR text string is refused"
    );
    like( $@, qr/Unsupported curve 1/, "... with the expected message" );
};

done_testing();

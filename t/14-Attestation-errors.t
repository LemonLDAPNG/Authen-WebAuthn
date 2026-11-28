use Test::More;
use CBOR::XS;
use MIME::Base64 qw(encode_base64url decode_base64url);
use Net::SSLeay;
use strict;

use Authen::WebAuthn;

use lib ".";
require 't/certs.pl';
require 't/responses.pl';

$Authen::WebAuthn::SSLeayChainVerifier::verification_time = 1698765432;

my $webauthn = Authen::WebAuthn->new(
    origin => "http://localhost:5000",
    rp_id  => "localhost",
);

my %packed = %main::packed_attestation_response;
my %u2f    = %main::u2f_attestation_response;

# Re-encodes a response with its attestation statement changed
sub with_statement {
    my ( $response, $change ) = @_;
    my $object = CBOR::XS::decode_cbor(
        decode_base64url( $response->{attestation_object_b64} ) );
    $change->( $object->{attStmt} );
    return (
        %$response,
        attestation_object_b64 => encode_base64url(
            CBOR::XS->new->text_keys(1)->encode($object)
        ),
    );
}

sub register {
    my (%params) = @_;
    return scalar eval { $webauthn->validate_registration(%params) };
}

subtest "trust_anchors as a code reference" => sub {
    my %seen;
    my $reg = register(
        %packed,
        trust_anchors => sub {
            %seen = @_;
            return [$main::yubico_u2f_root];
        },
    );
    ok( $reg, "Registration succeeds" ) or diag($@);
    is( $seen{attestation_type},   "Basic",  "Given the attestation type" );
    is( $seen{attestation_format}, "packed", "Given the attestation format" );
    like(
        $seen{aaguid},
        qr/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
        "Given the AAGUID"
    );

    ok( !register( %packed, trust_anchors => sub { "not a list" } ),
        "A code reference that does not return a list is refused" );
    like( $@, qr/trust_anchors sub must return an ARRAY reference/,
        "With the expected message" );

    ok( !register( %packed, trust_anchors => "not a list" ),
        "A trust_anchors that is neither is refused" );
    like( $@, qr/trust_anchors parameter must be a CODE or ARRAY reference/,
        "With the expected message" );
};

subtest "A trust anchor that is not a certificate" => sub {
    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    for my $case (
        [ ["garbage"], 0 ],
        [ [undef], 0 ],
        [ [ $main::yubico_u2f_root, "garbage" ], 1 ],
        [ [ "garbage", $main::yubico_u2f_root ], 0 ],
      )
    {
        my ( $anchors, $at ) = @$case;
        for my $untrusted ( 0, 1 ) {
            ok(
                !register(
                    %packed,
                    trust_anchors               => $anchors,
                    allow_untrusted_attestation => $untrusted,
                ),
                "Registration fails"
                  . ( $untrusted ? " with allow_untrusted_attestation" : "" )
            );
            like(
                $@,
                qr/^Trust anchor $at is not a PEM certificate/,
                "With the expected message"
            );
            is( Net::SSLeay::ERR_peek_error(),
                0, "OpenSSL's error queue is left empty" );
        }
    }
    is_deeply( \@warnings, [], "No warnings" );
};

subtest "A certificate that does not parse" => sub {
    for my $response ( \%packed, \%u2f ) {
        my $format = $response == \%packed ? "packed" : "fido-u2f";
        ok(
            !register(
                with_statement(
                    $response,
                    sub { $_[0]->{x5c} = ["\x30\x03\x02\x01\x01"] }
                ),
                trust_anchors => [$main::yubico_u2f_root],
            ),
            "Refused with $format"
        );
        like( $@, qr/Failed to validate attestation/, "... as such" );
        is( Net::SSLeay::ERR_peek_error(), 0,
            "... leaving OpenSSL's error queue empty" );
    }
};

subtest "Packed attestation" => sub {
    ok(
        !register(
            with_statement( \%packed, sub { $_[0]->{sig} = "x" x 70 } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A wrong signature is refused"
    );
    like( $@, qr/Invalid attestation signature/, "With the expected message" );

    ok(
        !register(
            with_statement( \%packed, sub { $_[0]->{x5c} = "not a list" } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A certificate field that is not a list is refused"
    );
    like( $@, qr/Invalid certificate field in attestation statement/,
        "With the expected message" );
};

subtest "FIDO U2F attestation" => sub {
    ok(
        !register(
            with_statement( \%u2f, sub { delete $_[0]->{x5c} } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A missing certificate is refused"
    );
    like( $@, qr/Missing certificate field in attestation statement/,
        "With the expected message" );

    ok(
        !register(
            with_statement(
                \%u2f, sub { push @{ $_[0]->{x5c} }, $_[0]->{x5c}->[0] }
            ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "Two certificates are refused"
    );
    like(
        $@,
        qr/fido-u2f attestation must have exactly one certificate/,
        "With the expected message"
    );

    ok(
        !register(
            with_statement( \%u2f, sub { $_[0]->{sig} = "x" x 70 } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A wrong signature is refused"
    );
    like( $@, qr/Signature verification failed/, "With the expected message" );

    ok(
        !register(
            with_statement( \%u2f, sub { $_[0]->{sig} = "\x{263a}" x 70 } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A signature that is a text string is refused"
    );
    like(
        $@,
        qr/Attestation statement signature is not a byte string/,
        "With the expected message"
    );

    my @warnings;
    local $SIG{__WARN__} = sub { push @warnings, @_ };
    ok(
        !register(
            with_statement( \%u2f, sub { push @{ $_[0]->{x5c} }, undef } ),
            trust_anchors => [$main::yubico_u2f_root],
        ),
        "A certificate that is null is refused"
    );
    like( $@, qr/Invalid certificate field in attestation statement/,
        "With the expected message" );
    is_deeply( \@warnings, [], "... and no warnings" );
};

done_testing();

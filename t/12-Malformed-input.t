use Test::More;
use MIME::Base64 qw(encode_base64url);
use CBOR::XS;
use JSON;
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

my $credential_pubkey_b64 = encode_base64url( $authenticator->encode_cosekey );

# Errors a caller should never see: Perl's own, from data of the wrong shape
my $RAW_PERL_ERROR = qr/
    \b(?:HASH|ARRAY|CODE|SCALAR)\ ref\b
  | \bNot\ an?\ \w+\ reference\b
  | \bCan't\ (?:use|call|locate)\b
  | \buninitialized\b
/x;

# An error can quote the corrupted bytes, which need not be valid UTF-8
sub is_raw_error {
    my ($error) = @_;
    utf8::encode($error);
    return $error =~ $RAW_PERL_ERROR;
}

my @warnings;
$SIG{__WARN__} = sub { push @warnings, @_ };

my $registration = $authenticator->get_credential_response(
    { request => { challenge => "abc" } } )->{response};
my $assertion = $authenticator->get_assertion_response(
    { request => { challenge => "def" } } );

sub register_raw {
    my (%parts) = @_;
    return scalar eval {
        $rp->validate_registration(
            challenge_b64        => "abc",
            client_data_json_b64 => encode_base64url(
                $parts{client_data} // $registration->{clientDataJSON}
            ),
            attestation_object_b64 => encode_base64url(
                $parts{attestation_object}
                  // $registration->{attestationObject}
            ),
        );
    };
}

sub authenticate_raw {
    my (%parts) = @_;
    return scalar eval {
        $rp->validate_assertion(
            challenge_b64         => "def",
            credential_pubkey_b64 => $credential_pubkey_b64,
            stored_sign_count    => 0,
            client_data_json_b64 => encode_base64url(
                $parts{client_data}
                  // $assertion->{response}->{clientDataJSON}
            ),
            authenticator_data_b64 => encode_base64url(
                $parts{authenticator_data}
                  // $assertion->{response}->{authenticatorData}
            ),
            signature_b64 =>
              encode_base64url( $assertion->{response}->{signature} ),
            %{ $parts{options} || {} },
        );
    };
}

sub refused {
    my ( $result, $error, $message, $name ) = @_;
    ok( !$result, $name );
    like( $error, $message, "... with the expected message" );
}

subtest "Values of the wrong type" => sub {
    my $map = sub { CBOR::XS->new->text_keys(1)->encode(shift) };
    my $valid = CBOR::XS::decode_cbor( $registration->{attestationObject} );

    refused( register_raw( attestation_object => $map->( [ 1, 2 ] ) ),
        $@, qr/Attestation object is not a map/, "Attestation object" );
    refused(
        register_raw(
            attestation_object => $map->( { %$valid, attStmt => "x" } )
        ),
        $@,
        qr/Attestation statement is not a map/,
        "Attestation statement"
    );
    refused(
        register_raw(
            attestation_object => $map->( { %$valid, authData => [] } )
        ),
        $@,
        qr/Authenticator data is not a byte string/,
        "Authenticator data"
    );
    refused(
        register_raw(
            attestation_object => $map->( { %$valid, fmt => undef } )
        ),
        $@,
        qr/Attestation statement format is missing/,
        "Attestation statement format"
    );
    refused( authenticate_raw( client_data => "[]" ),
        $@, qr/Client data is not a JSON object/, "Client data" );
    refused(
        authenticate_raw(
            client_data => encode_json( { type => ["webauthn.get"] } )
        ),
        $@,
        qr/Client data member type is not a string/,
        "Client data member"
    );
    my $bytes_fmt = $valid->{fmt};
    utf8::downgrade($bytes_fmt);
    refused(
        register_raw(
            attestation_object => $map->( { %$valid, fmt => $bytes_fmt } )
        ),
        $@,
        qr/Attestation statement format is not a text string/,
        "An attestation statement format that is a byte string"
    );
    refused(
        register_raw( attestation_object => pack( "H*", "bfeb" ) ),
        $@, qr/corrupted CBOR data/, "Malformed map"
    );

    # The credential ID length, after the 37 byte header and 16 byte AAGUID,
    # claims more bytes than there are
    my $auth_data = $valid->{authData};
    substr( $auth_data, 53, 2 ) = pack( "n", 1000 );
    refused(
        register_raw(
            attestation_object => $map->( { %$valid, authData => $auth_data } )
        ),
        $@,
        qr/Attested credential data is truncated/,
        "A credential ID longer than the data"
    );
};

# Random corruption of real responses, with a fixed seed
subtest "Corrupted responses" => sub {
    srand(20261121);

    sub corrupt {
        my ($bytes) = @_;
        for ( 1 .. 1 + int rand 3 ) {
            my $at   = int rand length $bytes;
            my $kind = rand;
            if ( $kind < .6 ) {
                substr( $bytes, $at, 1 ) = chr int rand 256;
            }
            elsif ( $kind < .8 ) {
                $bytes = substr( $bytes, 0, $at );
            }
            else {
                substr( $bytes, $at, 0 ) =
                  join( "", map { chr int rand 256 } 1 .. 1 + int rand 8 );
            }
        }
        return $bytes;
    }

    my ( @raw_errors, $altered_accepted );
    for ( 1 .. 500 ) {
        register_raw(
            attestation_object => corrupt( $registration->{attestationObject} )
        );
        push @raw_errors, $@ if is_raw_error($@);

        my $data   = corrupt( $assertion->{response}->{authenticatorData} );
        my $result = authenticate_raw( authenticator_data => $data );
        push @raw_errors, $@ if is_raw_error($@);
        $altered_accepted++
          if $result
          and $data ne $assertion->{response}->{authenticatorData};
    }


    # Random bytes seldom leave data that decodes to a value of the wrong
    # type, so each byte is also rewritten as every other CBOR major type
    # with the same argument
    my $retyped = sub {
        my ( $bytes, $try ) = @_;
        for my $at ( 0 .. length($bytes) - 1 ) {
            my $byte = ord substr( $bytes, $at, 1 );
            for my $major ( grep { $_ != $byte >> 5 } 0 .. 7 ) {
                my $copy = $bytes;
                substr( $copy, $at, 1 ) = chr( ( $byte & 0x1f ) | $major << 5 );
                $try->($copy);
                push @raw_errors, $@ if is_raw_error($@);
            }
        }
    };
    $retyped->(
        $registration->{attestationObject},
        sub { register_raw( attestation_object => $_[0] ) }
    );
    $retyped->(
        $assertion->{response}->{authenticatorData},
        sub { authenticate_raw( authenticator_data => $_[0] ) }
    );

    is_deeply( \@raw_errors, [], "Every refusal has its own message" );
    ok( !$altered_accepted, "No altered authenticator data is accepted" );
};

subtest "A missing parameter" => sub {
    my %registration = (
        challenge_b64        => "abc",
        client_data_json_b64 =>
          encode_base64url( $registration->{clientDataJSON} ),
        attestation_object_b64 =>
          encode_base64url( $registration->{attestationObject} ),
    );
    my %assertion = (
        challenge_b64         => "def",
        credential_pubkey_b64 => $credential_pubkey_b64,
        stored_sign_count    => 0,
        client_data_json_b64 =>
          encode_base64url( $assertion->{response}->{clientDataJSON} ),
        authenticator_data_b64 =>
          encode_base64url( $assertion->{response}->{authenticatorData} ),
        signature_b64 =>
          encode_base64url( $assertion->{response}->{signature} ),
    );
    my @cases = (
        ( map { [ validate_registration => \%registration, $_ ] }
              qw(client_data_json_b64 attestation_object_b64) ),
        ( map { [ validate_assertion => \%assertion, $_ ] }
              qw(credential_pubkey_b64 client_data_json_b64
              authenticator_data_b64 signature_b64) ),
    );
    for my $case (@cases) {
        my ( $method, $parameters, $name ) = @$case;
        my $before = @warnings;
        ok( !eval { $rp->$method( %$parameters, $name => undef ) },
            "$method without $name is refused" );
        like( $@, qr/Missing $name/, "... as missing" );
        is( scalar @warnings, $before, "... without warnings" );
    }
};

subtest "Token binding without a status" => sub {
    my $with_binding = sub {
        my ($json) = @_;
        return encode_json( { %{ decode_json($json) }, tokenBinding => {} } );
    };
    ok(
        register_raw(
            client_data => $with_binding->( $registration->{clientDataJSON} )
        ),
        "Registration"
    ) or diag($@);
    refused(
        authenticate_raw(
            client_data =>
              $with_binding->( $assertion->{response}->{clientDataJSON} )
        ),
        $@,
        qr/signature was not valid/,
        "Authentication reaches the signature, made without it"
    );
    is_deeply( \@warnings, [], "... without warnings" );
};

subtest "extension_results that is not a hash" => sub {
    for my $value ( "x", [] ) {
        refused(
            authenticate_raw( options => { extension_results => $value } ),
            $@,
            qr/^extension_results must be a HASH reference/,
            ref($value) || "A string"
        );
    }
};

# The flag says a CBOR map of extension outputs follows
subtest "Extension data" => sub {
    my $data = $assertion->{response}->{authenticatorData};
    substr( $data, 32, 1 ) = chr( ord( substr( $data, 32, 1 ) ) | 0x80 );

    ok( !authenticate_raw( authenticator_data => $data ),
        "The flag without extension data is refused" );
    like(
        $@,
        qr/^Extension data flag is set but there is no extension data/,
        "... with the expected message"
    );
    ok( !authenticate_raw( authenticator_data => $data . "\x80" ),
        "Extension data that is an array is refused" );
    like( $@, qr/^Extension data is not a map/,
        "... with the expected message" );
    ok( !authenticate_raw( authenticator_data => $data . "\xa0" ),
        "An empty map is read" );
    like( $@, qr/signature was not valid/,
        "... and the signature, made without it, is then refused" );
};

is_deeply( \@warnings, [], "No warnings" );

done_testing();

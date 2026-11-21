use Test::More;
use Crypt::PK::RSA;
use CBOR::XS;
use strict;

use Authen::WebAuthn;

# COSE_Key for an RSA public key (RFC 8230): kty RSA (3), alg, n, e.
# A Perl hash encodes its labels as strings, not integers, but they
# decode to the same hash keys; CBOR::XS::as_map needs CBOR::XS 1.83.
sub rsa_cose_key {
    my ( $key, $alg ) = @_;

    my $hash = $key->key2hash;
    return CBOR::XS::encode_cbor {
        1  => 3,
        3  => $alg,
        -1 => pack( "H*", $hash->{N} ),
        -2 => pack( "H*", $hash->{e} ),
    };
}

my $key = Crypt::PK::RSA->new;
$key->generate_key( 256, 65537 );
my $message = "authenticator data and client data hash";

# RFC 8230, section 2: the salt is as long as the hash output
subtest "PS256" => sub {
    my $verifier =
      Authen::WebAuthn::getPubKeyVerifier( rsa_cose_key( $key, -37 ) );

    ok(
        $verifier->(
            $key->sign_message( $message, "SHA256", "pss", 32 ), $message
        ),
        "PSS signature with a 32 byte salt is valid"
    );
    ok(
        !$verifier->(
            $key->sign_message( $message, "SHA256", "pss", 12 ), $message
        ),
        "PSS signature with another salt length is not"
    );
    ok(
        !$verifier->(
            $key->sign_message( "other", "SHA256", "pss", 32 ), $message
        ),
        "Signature of another message is not"
    );
};

done_testing();

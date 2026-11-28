package Authen::WebAuthn::Test;

use Mouse;
use CBOR::XS;
use MIME::Base64 qw(encode_base64url decode_base64url);
use Digest::SHA qw(sha256);
use Crypt::PK::ECC;
use Crypt::PK::RSA;
use Crypt::OpenSSL::X509;
use Hash::Merge::Simple qw/merge/;
use JSON qw(encode_json decode_json);
use Authen::WebAuthn;
use utf8;

has origin => ( is => 'rw' );
has rp_id  => ( is => 'rw', lazy => 1, default => sub { $_[0]->origin } );
has credential_id => ( is => 'rw' );
has aaguid        => ( is => 'rw' );
has key           => ( is => 'rw' );
has sign_count    => ( is => 'rw', default => 0 );

# COSE algorithm; by default, inferred from the key
has alg => ( is => 'rw', lazy => 1, builder => '_build_alg' );

# "none", "packed" or "fido-u2f"
has attestation_format => ( is => 'rw', default => 'none' );

# For "packed" with a certificate, and "fido-u2f": the attestation key, and
# its certificate followed by any intermediates, all PEM. Without them,
# "packed" is self attestation.
has attestation_key          => ( is => 'rw' );
has attestation_certificates => ( is => 'rw' );

# ECDSA curve name => COSE algorithm and hash. P-384 is for attestation keys
# the module must refuse.
my %EC_CURVES = (
    secp256r1 => { alg => -7,  hash => 'SHA256' },
    secp384r1 => { alg => -35, hash => 'SHA384' },
);

my %RSA_SIGNATURES = (
    -257   => [ 'SHA256', 'v1.5' ],
    -37    => [ 'SHA256', 'pss', 32 ],
    -65535 => [ 'SHA1', 'v1.5' ],
);

use constant {
    FLAG_UP => 1,
    FLAG_UV => 4,
    FLAG_AT => 64,
    FLAG_ED => 128,
};

sub makeAttestedCredentialData {
    my ($acd) = @_;
    return '' unless ($acd);

    my $aaguid              = exportAaguid( $acd->{aaguid} );
    my $credentialIdLength  = pack( 'n', length( $acd->{credentialId} ) );
    my $credentialId        = $acd->{credentialId};
    my $credentialPublicKey = $acd->{credentialPublicKey};
    my $attestedCredentialData =
      ( $aaguid . $credentialIdLength . $credentialId . $credentialPublicKey );

    return $attestedCredentialData;
}

sub makeAuthData {
    my ($authdata) = @_;

    my $rpIdHash  = $authdata->{rpIdHash};
    my $flags     = pack( 'C', makeFlags( $authdata->{flags} ) );
    my $signCount = pack( 'N', $authdata->{signCount} );
    my $acd = makeAttestedCredentialData( $authdata->{attestedCredentialData} );
    my $ed =
      $authdata->{extensions} ? _canonical_cbor( $authdata->{extensions} ) : '';
    my $res = $rpIdHash . $flags . $signCount . $acd . $ed;

    return $res;
}

sub makeAttestationObject {
    my ($dat) = @_;

    my $auth_data = makeAuthData( $dat->{authData} );

    # A code reference is given the authenticator data it signs
    my $att_stmt = $dat->{attStmt} // {};
    $att_stmt = $att_stmt->($auth_data) if ref($att_stmt) eq 'CODE';

    # A text string, as CBOR::XS encodes a character string
    my $fmt = $dat->{fmt};
    utf8::upgrade($fmt) if defined $fmt;

    my $attestationObject = {
        'fmt'      => $fmt,
        'authData' => $auth_data,
        'attStmt'  => $att_stmt,
    };

    return _canonical_cbor($attestationObject);
}

sub makeFlags {
    my ($flags) = @_;
    my $up = $flags->{userPresent}  ? 1 : 0;
    my $uv = $flags->{userVerified} ? 1 : 0;
    my $at = $flags->{atIncluded}   ? 1 : 0;
    my $ed = $flags->{edIncluded}   ? 1 : 0;
    return ( FLAG_UP * $up + FLAG_UV * $uv + FLAG_AT * $at + FLAG_ED * $ed );
}

# Transform string GUID into binary
sub exportAaguid {
    my ($aaguid) = @_;
    $aaguid =~ s/-//g;

    if ( length($aaguid) == 32 ) {
        return pack( 'H*', $aaguid );
    }
    else {
        die "Invalid AAGUID length";
    }
}

sub encode_credential {
    my ( $self, $credential ) = @_;

    # Encode clientDataJSON
    if ( $credential->{response}->{clientDataJSON} ) {
        $credential->{response}->{clientDataJSON} =
          encode_base64url( $credential->{response}->{clientDataJSON} );
    }

    # Encode attestationObject
    if ( $credential->{response}->{attestationObject} ) {
        $credential->{response}->{attestationObject} =
          encode_base64url( $credential->{response}->{attestationObject} );
    }

    # Encode authenticatorData
    if ( $credential->{response}->{authenticatorData} ) {
        $credential->{response}->{authenticatorData} =
          encode_base64url( $credential->{response}->{authenticatorData} );
    }

    # Encode signature
    if ( $credential->{response}->{signature} ) {
        $credential->{response}->{signature} =
          encode_base64url( $credential->{response}->{signature} );
    }

    # Encode rawId
    if ( $credential->{rawId} ) {
        $credential->{rawId} = encode_base64url( $credential->{rawId} );
    }

    return JSON->new->utf8->pretty->encode($credential);
}

# A PEM key, as a CryptX object of whichever type it holds
sub _read_key {
    my ($pem) = @_;
    for my $class (qw(Crypt::PK::ECC Crypt::PK::RSA)) {
        my $pk = eval { $class->new( \$pem ) };
        return $pk if $pk;
    }
    die "Unsupported key";
}

sub _pk { _read_key( $_[0]->key ) }

sub _build_alg { _alg_for( $_[0]->_pk ) }

sub _alg_for {
    my ($pk) = @_;
    return -257 if $pk->isa('Crypt::PK::RSA');
    my $curve = $EC_CURVES{ $pk->key2hash->{curve_name} }
      or die "Unsupported curve " . $pk->key2hash->{curve_name};
    return $curve->{alg};
}

# CBOR as authenticators encode it (CTAP2 canonical form): map keys sorted
# shortest first, then bytewise. It is also the same in every run, which
# CBOR::XS's encoding of a Perl hash is not. Map keys are text.
sub _canonical_cbor {
    my ($value) = @_;
    return CBOR::XS::encode_cbor( _canonical($value) );
}

sub _canonical {
    my ($value) = @_;

    if ( ref($value) eq 'HASH' ) {
        return CBOR::XS::as_map [
            map { CBOR::XS::as_text($_) => _canonical( $value->{$_} ) }
            sort { length($a) <=> length($b) or $a cmp $b } keys %$value
        ];
    }
    return [ map { _canonical($_) } @$value ] if ref($value) eq 'ARRAY';
    return $value;
}

sub encode_cosekey {
    my ($self) = @_;

    my $pk  = $self->_pk;
    my $alg = $self->alg;

    if ( $pk->isa('Crypt::PK::RSA') ) {
        my $hash = $pk->key2hash;
        return CBOR::XS::encode_cbor CBOR::XS::as_map [
            1  => 3,                           # kty RSA
            3  => $alg + 0,
            -1 => pack( 'H*', $hash->{N} ),
            -2 => pack( 'H*', $hash->{e} ),
        ];
    }

    return Authen::WebAuthn::_ecc_obj_to_cose($pk);
}

sub sign {
    my ( $self, $message ) = @_;
    return _sign_with( $self->_pk, $self->alg, $message );
}

sub _sign_with {
    my ( $pk, $alg, $message ) = @_;

    if ( $pk->isa('Crypt::PK::RSA') ) {
        my $options = $RSA_SIGNATURES{$alg}
          or die "Unsupported RSA algorithm $alg";
        return $pk->sign_message( $message, @$options );
    }
    return $pk->sign_message( $message,
        $EC_CURVES{ $pk->key2hash->{curve_name} }->{hash} );
}

sub _der {
    my ($pem) = @_;
    return Crypt::OpenSSL::X509->new_from_string($pem)
      ->as_string(Crypt::OpenSSL::X509::FORMAT_ASN1);
}

# The attestation statement for this format, as a function of the
# authenticator data it signs
sub _attestation_statement {
    my ( $self, $client_data_json ) = @_;

    my $format = $self->attestation_format;
    return {} if $format eq 'none';

    my $certificates = $self->attestation_certificates;
    my $x5c = $certificates ? [ map { _der($_) } @$certificates ] : undef;
    my $attestation_key =
      $self->attestation_key ? _read_key( $self->attestation_key ) : undef;

    if ( $format eq 'fido-u2f' ) {
        die "fido-u2f needs an attestation key and certificate"
          unless $attestation_key and $x5c;
        return sub {
            my ($auth_data) = @_;
            my $public_key = $self->_pk->export_key_raw('public');
            return {
                sig => $attestation_key->sign_message(
                    "\x00"
                      . sha256( $self->rp_id )
                      . sha256( ${$client_data_json} )
                      . $self->credential_id
                      . $public_key,
                    'SHA256'
                ),
                x5c => [ $x5c->[0] ],
            };
        };
    }

    die "Unsupported attestation format $format" unless $format eq 'packed';
    return sub {
        my ($auth_data) = @_;
        my $signed = $auth_data . sha256( ${$client_data_json} );
        return { alg => $self->alg + 0, sig => $self->sign($signed) }
          unless $attestation_key;

        my $alg = _alg_for($attestation_key);
        return {
            alg => $alg + 0,
            sig => _sign_with( $attestation_key, $alg, $signed ),
            x5c => $x5c,
        };
    };
}

sub get_credential_response {
    my ( $self, $input, $override ) = @_;

    my $challenge = $input->{request}->{challenge};
    my $uv = $input->{request}->{authenticatorSelection}->{userVerification}
      || "preferred";

    # Filled in below, once the client data is encoded
    my $client_data_json;
    my $att_stmt = $self->_attestation_statement( \$client_data_json );

    # Everything is build from this array, you can override it for testing
    # various scenarios
    my $credential = merge {
        response => {
            type           => "public-key",
            rawId          => $self->credential_id,
            id             => encode_base64url( $self->credential_id ),
            clientDataJSON => {
                type        => "webauthn.create",
                challenge   => "$challenge",
                origin      => $self->origin,
                crossOrigin => JSON::false,
            },
            attestationObject => {
                'fmt'      => $self->attestation_format,
                'authData' => {
                    rpIdHash => sha256( $self->rp_id ),
                    flags    => {
                        userPresent => 1,
                        ( $uv eq "required" ? ( userVerified => 1 ) : () ),
                        atIncluded => 1,
                    },
                    signCount              => $self->sign_count,
                    attestedCredentialData => {
                        aaguid              => $self->aaguid,
                        credentialId        => $self->credential_id,
                        credentialPublicKey => $self->encode_cosekey,
                    },
                },
                'attStmt' => $att_stmt,
            }
        }
    }, $override;

    $client_data_json = $credential->{response}->{clientDataJSON} =
      encode_json $credential->{response}->{clientDataJSON};
    $credential->{response}->{attestationObject} =
      makeAttestationObject $credential->{response}->{attestationObject};

    return $credential;
}

sub get_assertion_response {
    my ( $self, $input, $override ) = @_;

    my $challenge = $input->{request}->{challenge};
    my $uv        = $input->{request}->{userVerification} || "preferred";

    # Everything is build from this array, you can override it for testing
    # various scenarios
    my $credential = merge {
        type     => "public-key",
        rawId    => $self->credential_id,
        id       => encode_base64url( $self->credential_id ),
        response => {
            clientDataJSON => {
                type        => "webauthn.get",
                challenge   => "$challenge",
                origin      => $self->origin,
                crossOrigin => JSON::false,
            },
            authenticatorData => {
                rpIdHash => sha256( $self->rp_id ),
                flags    => {
                    userPresent => 1,
                    ( $uv eq "required" ? ( userVerified => 1 ) : () ),
                },
                signCount => $self->sign_count,
            },
            userHandle => "",    #TODO
        }
    }, $override;

    my $clientData = {
        type        => "webauthn.get",
        challenge   => "$challenge",
        origin      => $self->origin,
        crossOrigin => JSON::false,
    };
    $credential->{response}->{clientDataJSON} =
      encode_json $credential->{response}->{clientDataJSON};
    $credential->{response}->{authenticatorData} =
      makeAuthData $credential->{response}->{authenticatorData};

    my $hash      = sha256( $credential->{response}->{clientDataJSON} );
    my $authData  = $credential->{response}->{authenticatorData};
    my $signature = $self->sign( $authData . $hash );

    # Add signature to hash unless we have overriden it
    unless ( $credential->{response}->{signature} ) {
        $credential->{response}->{signature} = $signature;
    }

    return $credential;
}

1;


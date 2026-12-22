package web

// A minimal software authenticator (ES256, "none" attestation) so passkey ceremonies can
// be tested without a browser or a device. It plays both the browser (clientDataJSON)
// and the authenticator (authenticatorData, signature).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

type softKey struct {
	t          *testing.T
	rpID       string
	origin     string // what the "browser" reports in clientDataJSON
	credID     []byte
	key        *ecdsa.PrivateKey
	userHandle []byte
	counter    uint32
	synced     bool // backup eligible + backed up
	noUV       bool // pretend user verification didn't happen
}

func newSoftKey(t *testing.T, rpID, origin string) *softKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &softKey{t: t, rpID: rpID, origin: origin, credID: id, key: key, counter: 0}
}

var b64 = base64.RawURLEncoding

// pkOptions is the part of PublicKeyCredentialCreation/RequestOptions the key reads.
type pkOptions struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	ExcludeCredentials []struct {
		ID string `json:"id"`
	} `json:"excludeCredentials"`
}

func decodeOptions(t *testing.T, publicKey any) pkOptions {
	t.Helper()
	raw, err := json.Marshal(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	var o pkOptions
	if err := json.Unmarshal(raw, &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func (k *softKey) flags() byte {
	f := byte(flagUP)
	if !k.noUV {
		f |= flagUV
	}
	if k.synced {
		f |= flagBE | flagBS
	}
	return f
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *softKey) authData(extra byte, tail []byte) []byte {
	rp := sha256.Sum256([]byte(k.rpID))
	out := append([]byte{}, rp[:]...)
	out = append(out, k.flags()|extra)
	out = binary.BigEndian.AppendUint32(out, k.counter)
	return append(out, tail...)
}

// create answers navigator.credentials.create and returns the JSON the browser posts.
func (k *softKey) create(publicKey any) json.RawMessage {
	k.t.Helper()
	o := decodeOptions(k.t, publicKey)
	uh, err := b64.DecodeString(o.User.ID)
	if err != nil {
		k.t.Fatalf("user.id: %v", err)
	}
	k.userHandle = uh
	x, y := k.key.PublicKey.X.FillBytes(make([]byte, 32)), k.key.PublicKey.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		k.t.Fatal(err)
	}
	var att []byte
	att = append(att, make([]byte, 16)...) // AAGUID (zero, as "none" attestation does)
	att = binary.BigEndian.AppendUint16(att, uint16(len(k.credID)))
	att = append(att, k.credID...)
	att = append(att, cose...)
	attObj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(flagAT, att)})
	if err != nil {
		k.t.Fatal(err)
	}
	return k.reply(map[string]any{
		"clientDataJSON":    b64.EncodeToString(k.clientData("webauthn.create", o.Challenge)),
		"attestationObject": b64.EncodeToString(attObj),
		"transports":        []string{"internal", "hybrid"},
	})
}

// get answers navigator.credentials.get (discoverable) and returns the posted JSON.
func (k *softKey) get(publicKey any) json.RawMessage {
	k.t.Helper()
	o := decodeOptions(k.t, publicKey)
	k.counter++
	ad := k.authData(0, nil)
	cd := k.clientData("webauthn.get", o.Challenge)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	return k.reply(map[string]any{
		"clientDataJSON":    b64.EncodeToString(cd),
		"authenticatorData": b64.EncodeToString(ad),
		"signature":         b64.EncodeToString(sig),
		"userHandle":        b64.EncodeToString(k.userHandle),
	})
}

func (k *softKey) reply(response map[string]any) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"id": b64.EncodeToString(k.credID), "rawId": b64.EncodeToString(k.credID), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{}, "response": response,
	})
	return b
}

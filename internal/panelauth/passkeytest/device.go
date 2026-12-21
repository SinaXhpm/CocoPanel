// Package passkeytest is a browser and its passkey device for tests: it
// answers the panel's challenges with real keys and signatures.
package passkeytest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Device holds passkeys and answers as navigator.credentials does. What it
// is told to do wrong, no browser would.
type Device struct {
	// Origin is the address of the page, such as https://panel.example.test:2083.
	Origin string
	// Counts makes it count its uses, as security keys do; phones and
	// password managers send zero.
	Counts bool
	// SkipUserCheck leaves out the fingerprint, face or PIN.
	SkipUserCheck bool

	Keys []*Key
}

// Key is one passkey on a device.
type Key struct {
	ID, User []byte
	Host     string
	Uses     uint32
	Private  *ecdsa.PrivateKey
}

type bin = protocol.URLEncodedBase64

const flags = byte(protocol.FlagUserPresent | protocol.FlagBackupEligible | protocol.FlagBackupState)

func (d *Device) flags() byte {
	if d.SkipUserCheck {
		return flags
	}
	return flags | byte(protocol.FlagUserVerified)
}

func (d *Device) clientData(kind string, challenge bin) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": base64.RawURLEncoding.EncodeToString(challenge),
		"origin": d.Origin, "crossOrigin": false})
	return b
}

func authData(host string, flags byte, uses uint32, more []byte) []byte {
	sum := sha256.Sum256([]byte(host))
	b := append(sum[:], flags)
	return append(binary.BigEndian.AppendUint32(b, uses), more...)
}

// Create makes a passkey from the publicKey options of the panel and
// returns the credential as its toJSON does.
func (d *Device) Create(publicKey any) (json.RawMessage, error) {
	var ask struct {
		Challenge bin `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID bin `json:"id"`
		} `json:"user"`
		Exclude []struct {
			ID bin `json:"id"`
		} `json:"excludeCredentials"`
	}
	if err := reread(publicKey, &ask); err != nil {
		return nil, err
	}
	for _, x := range ask.Exclude {
		for _, k := range d.Keys {
			if bytes.Equal(k.ID, x.ID) {
				return nil, errors.New("InvalidStateError: this device has a passkey for the login")
			}
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &Key{ID: make([]byte, 32), User: ask.User.ID, Host: ask.RP.ID, Private: priv}
	if _, err := rand.Read(k.ID); err != nil {
		return nil, err
	}
	point, err := priv.PublicKey.Bytes() // 4, x, y
	if err != nil {
		return nil, err
	}
	pub, err := webauthncbor.Marshal(map[int]any{1: int(webauthncose.EllipticKey), 3: int(webauthncose.AlgES256),
		-1: int(webauthncose.P256), -2: point[1:33], -3: point[33:]})
	if err != nil {
		return nil, err
	}
	made := make([]byte, 16) // no maker's ID
	made = binary.BigEndian.AppendUint16(made, uint16(len(k.ID)))
	made = append(append(made, k.ID...), pub...)
	data := authData(k.Host, d.flags()|byte(protocol.FlagAttestedCredentialData), 0, made)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": data})
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	d.Keys = append(d.Keys, k)
	return json.Marshal(map[string]any{
		"id": bin(k.ID), "rawId": bin(k.ID), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{"credProps": map[string]any{"rk": true}},
		"response": map[string]any{"clientDataJSON": bin(d.clientData("webauthn.create", ask.Challenge)),
			"attestationObject": bin(object), "authenticatorData": bin(data), "publicKey": bin(spki),
			"publicKeyAlgorithm": int(webauthncose.AlgES256), "transports": []string{"internal", "hybrid"}},
	})
}

// Get signs in with the device's last passkey.
func (d *Device) Get(publicKey any) (json.RawMessage, error) {
	if len(d.Keys) == 0 {
		return nil, errors.New("NotAllowedError: no passkeys")
	}
	var ask struct {
		Challenge bin `json:"challenge"`
	}
	if err := reread(publicKey, &ask); err != nil {
		return nil, err
	}
	k := d.Keys[len(d.Keys)-1]
	if d.Counts {
		k.Uses++
	}
	data, client := authData(k.Host, d.flags(), k.Uses, nil), d.clientData("webauthn.get", ask.Challenge)
	sum := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(data), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Private, digest[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": bin(k.ID), "rawId": bin(k.ID), "type": "public-key", "authenticatorAttachment": "platform",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": bin(client), "authenticatorData": bin(data),
			"signature": bin(sig), "userHandle": bin(k.User)},
	})
}

// reread takes the options as the browser gets them, through JSON.
func reread(from, to any) error {
	b, err := json.Marshal(from)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, to)
}

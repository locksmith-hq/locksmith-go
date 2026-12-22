package locksmith

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/locksmith-hq/locksmith-go/gateway"
	"github.com/locksmith-hq/locksmith-go/internal/redact"
	"github.com/locksmith-hq/locksmith-go/internal/segment"
)

// KMS uses KMS keys the agent has a grant on, without ever holding one. Get it from
// AgentClient.KMS. A key is named by its id, such as "kms_orders". Inputs and results are plain
// bytes; the SDK does the base64 the API needs.
//
// An encryption context is optional (nil for none), is not secret and must be given again to
// decrypt.
type KMS struct{ agent *AgentClient }

// KMS returns the client's KMS operations.
func (c *AgentClient) KMS() KMS { return KMS{c} }

// KMSCiphertext is the result of Encrypt and ReEncrypt.
type KMSCiphertext struct {
	Ciphertext []byte
	KeyVersion int
	// SourceKeyVersion is the version that made the old ciphertext. Only ReEncrypt sets it.
	SourceKeyVersion int
}

// KMSPlaintext is the result of Decrypt. Its printed and JSON forms hide the plaintext.
type KMSPlaintext struct {
	Plaintext  []byte
	KeyVersion int
}

func (p KMSPlaintext) String() string {
	return redact.Describe("locksmith.KMSPlaintext", p, "Plaintext")
}

// GoString hides the plaintext.
func (p KMSPlaintext) GoString() string { return p.String() }

// MarshalJSON hides the plaintext.
func (p KMSPlaintext) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

// KMSDataKey is a new data key: use Plaintext to encrypt locally and drop it, store Ciphertext and
// Decrypt it later. Its printed and JSON forms hide the plaintext key.
type KMSDataKey struct {
	Plaintext  []byte
	Ciphertext []byte
	KeyVersion int
}

func (k KMSDataKey) String() string {
	return redact.Describe("locksmith.KMSDataKey", k, "Plaintext")
}

// GoString hides the plaintext key.
func (k KMSDataKey) GoString() string { return k.String() }

// MarshalJSON hides the plaintext key.
func (k KMSDataKey) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

// KMSSignature is the result of Sign.
type KMSSignature struct {
	Signature  []byte
	KeyVersion int
}

// KMSMAC is the result of GenerateMAC.
type KMSMAC struct {
	MAC        []byte
	KeyVersion int
}

// Encrypt encrypts plaintext with the key.
func (k KMS) Encrypt(ctx context.Context, key string, plaintext, encryptionContext []byte) (*KMSCiphertext, error) {
	r, err := k.do(ctx, key, gateway.Encrypt, gateway.KmsRequest{Plaintext: b64(plaintext), Context: optional(encryptionContext)})
	if err != nil {
		return nil, err
	}
	return r.ciphertext()
}

// Decrypt decrypts a ciphertext the key made.
func (k KMS) Decrypt(ctx context.Context, key string, ciphertext, encryptionContext []byte) (*KMSPlaintext, error) {
	r, err := k.do(ctx, key, gateway.Decrypt, gateway.KmsRequest{Ciphertext: b64(ciphertext), Context: optional(encryptionContext)})
	if err != nil {
		return nil, err
	}
	plaintext, err := r.bytes(r.Plaintext)
	if err != nil {
		return nil, err
	}
	return &KMSPlaintext{Plaintext: plaintext, KeyVersion: version(r.KeyVersion)}, nil
}

// ReEncrypt encrypts a ciphertext again under the key's newest version, without showing the
// plaintext to the agent. newContext replaces the encryption context; nil keeps it.
func (k KMS) ReEncrypt(ctx context.Context, key string, ciphertext, encryptionContext, newContext []byte) (*KMSCiphertext, error) {
	r, err := k.do(ctx, key, gateway.ReEncrypt, gateway.KmsRequest{
		Ciphertext: b64(ciphertext), Context: optional(encryptionContext), NewContext: optional(newContext),
	})
	if err != nil {
		return nil, err
	}
	return r.ciphertext()
}

// GenerateDataKey makes a new data key, returned both in plaintext and encrypted with the key.
func (k KMS) GenerateDataKey(ctx context.Context, key string, encryptionContext []byte) (*KMSDataKey, error) {
	r, err := k.do(ctx, key, gateway.GenerateDataKey, gateway.KmsRequest{Context: optional(encryptionContext)})
	if err != nil {
		return nil, err
	}
	plaintext, err := r.bytes(r.Plaintext)
	if err != nil {
		return nil, err
	}
	ciphertext, err := r.bytes(r.Ciphertext)
	if err != nil {
		return nil, err
	}
	return &KMSDataKey{Plaintext: plaintext, Ciphertext: ciphertext, KeyVersion: version(r.KeyVersion)}, nil
}

// Sign signs a message.
func (k KMS) Sign(ctx context.Context, key string, message []byte) (*KMSSignature, error) {
	r, err := k.do(ctx, key, gateway.Sign, gateway.KmsRequest{Message: b64(message)})
	if err != nil {
		return nil, err
	}
	signature, err := r.bytes(r.Signature)
	if err != nil {
		return nil, err
	}
	return &KMSSignature{Signature: signature, KeyVersion: version(r.KeyVersion)}, nil
}

// Verify reports whether signature is the key's signature of message. One that is not gives false
// and a nil error.
func (k KMS) Verify(ctx context.Context, key string, message, signature []byte) (bool, error) {
	r, err := k.do(ctx, key, gateway.Verify, gateway.KmsRequest{Message: b64(message), Signature: b64(signature)})
	if err != nil {
		return false, err
	}
	return r.valid()
}

// GenerateMAC makes a MAC of a message.
func (k KMS) GenerateMAC(ctx context.Context, key string, message []byte) (*KMSMAC, error) {
	r, err := k.do(ctx, key, gateway.GenerateMac, gateway.KmsRequest{Message: b64(message)})
	if err != nil {
		return nil, err
	}
	mac, err := r.bytes(r.Mac)
	if err != nil {
		return nil, err
	}
	return &KMSMAC{MAC: mac, KeyVersion: version(r.KeyVersion)}, nil
}

// VerifyMAC reports whether mac is the key's MAC of message. One that is not gives false and a nil
// error.
func (k KMS) VerifyMAC(ctx context.Context, key string, message, mac []byte) (bool, error) {
	r, err := k.do(ctx, key, gateway.VerifyMac, gateway.KmsRequest{Message: b64(message), Mac: b64(mac)})
	if err != nil {
		return false, err
	}
	return r.valid()
}

// errKMSAnswer never quotes the answer, which may hold a plaintext.
var errKMSAnswer = errors.New("locksmith: unexpected KMS answer")

type kmsResult struct{ gateway.KmsResult }

func (k KMS) do(ctx context.Context, key string, op gateway.KmsOperationParamsOperation, req gateway.KmsRequest) (*kmsResult, error) {
	id, err := segment.Escape(key)
	if err != nil {
		return nil, err
	}
	var out kmsResult
	path := "/v1/kms/keys/" + id + "/" + string(op)
	if err := k.agent.gatewayCall(ctx, http.MethodPost, path, req, &out.KmsResult); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *kmsResult) bytes(field *string) ([]byte, error) {
	if field == nil {
		return nil, errKMSAnswer
	}
	data, err := base64.StdEncoding.DecodeString(*field)
	if err != nil {
		return nil, errKMSAnswer
	}
	return data, nil
}

func (r *kmsResult) ciphertext() (*KMSCiphertext, error) {
	data, err := r.bytes(r.Ciphertext)
	if err != nil {
		return nil, err
	}
	return &KMSCiphertext{Ciphertext: data, KeyVersion: version(r.KeyVersion), SourceKeyVersion: version(r.SourceKeyVersion)}, nil
}

func (r *kmsResult) valid() (bool, error) {
	if r.Valid == nil {
		return false, errKMSAnswer
	}
	return *r.Valid, nil
}

func version(v *int32) int {
	if v == nil {
		return 0
	}
	return int(*v)
}

func b64(data []byte) *string {
	s := base64.StdEncoding.EncodeToString(data)
	return &s
}

func optional(data []byte) *string {
	if data == nil {
		return nil
	}
	return b64(data)
}

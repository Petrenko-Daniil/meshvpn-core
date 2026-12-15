package bundle

import (
	"io"

	"meshvpn.local/core/crypto"
)

// DeviceCredsContext is the sealed box context of README §5.1.
func DeviceCredsContext(networkID, deviceID []byte, seq uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeDeviceCreds, NetworkID: networkID, RecipientID: deviceID, Generation: seq}
}

// NodeKeyContext is the sealed box context of README §5.2.
func NodeKeyContext(networkID, nodeID []byte, generation uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeKNode, NetworkID: networkID, RecipientID: nodeID, Generation: generation}
}

// SealDeviceCreds encodes c and seals it for the device key pk, bound to the
// bundle's network, the device and the bundle Seq (README §5.1).
func SealDeviceCreds(rand io.Reader, pk crypto.BoxPublicKey, networkID []byte, seq uint64, c *DeviceCreds) ([]byte, error) {
	pt, err := c.Encode()
	if err != nil {
		return nil, err
	}
	return crypto.Seal(rand, pk, DeviceCredsContext(networkID, c.DeviceID, seq), pt)
}

// OpenDeviceCreds opens a device-creds box (README §6.2 steps 1-2) and returns
// the decoded creds and the plaintext. A failed open gives creds_open_failed,
// a plaintext that fails step 1 gives bad_creds.
func OpenDeviceCreds(sk []byte, box, networkID, deviceID []byte, seq uint64) (*DeviceCreds, []byte, error) {
	pt, err := openBox(sk, box, DeviceCredsContext(networkID, deviceID, seq))
	if err != nil {
		return nil, nil, failf(CodeCredsOpenFailed, err.Error())
	}
	c, err := DecodeDeviceCreds(pt)
	if err != nil {
		return nil, nil, failf(CodeBadCreds, err.Error())
	}
	return c, pt, nil
}

// SealNodeKey seals K_N[g] for the node key pk (README §5.2).
func SealNodeKey(rand io.Reader, pk crypto.BoxPublicKey, networkID, nodeID []byte, generation uint64, key [NodeKeySize]byte) (NodeKeyBox, error) {
	box, err := crypto.Seal(rand, pk, NodeKeyContext(networkID, nodeID, generation), key[:])
	if err != nil {
		return NodeKeyBox{}, err
	}
	return NodeKeyBox{Generation: generation, Box: box}, nil
}

// OpenNodeKey opens one NodeKeyBox (README §6.3 steps 2-3).
func OpenNodeKey(sk []byte, nk *NodeKeyBox, networkID, nodeID []byte) ([NodeKeySize]byte, error) {
	var out [NodeKeySize]byte
	pt, err := openBox(sk, nk.Box, NodeKeyContext(networkID, nodeID, nk.Generation))
	if err != nil {
		return out, failf(CodeNodeKeyOpenFailed, err.Error())
	}
	if len(pt) != NodeKeySize {
		return out, fail(CodeBadNodeKey)
	}
	copy(out[:], pt)
	return out, nil
}

func openBox(sk, box []byte, ctx crypto.SealContext) ([]byte, error) {
	if len(sk) != crypto.BoxKeySize {
		return nil, crypto.ErrBoxKeySize
	}
	var k crypto.BoxPrivateKey
	copy(k[:], sk)
	return crypto.Open(k, ctx, box)
}

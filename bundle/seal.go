package bundle

import (
	"bytes"
	"io"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/extsub"
)

// DeviceCredsContext is the sealed box context of README §5.1.
func DeviceCredsContext(networkID, deviceID []byte, seq uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeDeviceCreds, NetworkID: networkID, RecipientID: deviceID, Generation: seq}
}

// DeviceViewContext is the sealed box context of README §5.4: the view is
// bound to the bundle's network, the device and the bundle Seq.
func DeviceViewContext(networkID, deviceID []byte, seq uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeDeviceView, NetworkID: networkID, RecipientID: deviceID, Generation: seq}
}

// SealDeviceView encodes v and seals it for the device key pk (README §5.4).
func SealDeviceView(rand io.Reader, pk crypto.BoxPublicKey, networkID []byte, seq uint64, v *ClientView) ([]byte, error) {
	pt, err := v.Encode()
	if err != nil {
		return nil, err
	}
	return crypto.Seal(rand, pk, DeviceViewContext(networkID, v.DeviceID, seq), pt)
}

// OpenDeviceView opens a device-view box (README §6.1 step 1) and returns the
// plaintext. The plaintext still has to pass DecodeClientView and CheckView.
// A failed open gives view_open_failed.
func OpenDeviceView(sk []byte, box, networkID, deviceID []byte, seq uint64) ([]byte, error) {
	pt, err := openBox(sk, box, DeviceViewContext(networkID, deviceID, seq))
	if err != nil {
		return nil, failf(CodeViewOpenFailed, err.Error())
	}
	return pt, nil
}

// NodeKeyContext is the sealed box context of README §5.2.
func NodeKeyContext(networkID, nodeID []byte, generation uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeKNode, NetworkID: networkID, RecipientID: nodeID, Generation: generation}
}

// NodeExtCredsContext is the sealed box context of README §5.3: the box is
// bound to the bundle's network, the gateway node and the bundle Seq.
func NodeExtCredsContext(networkID, nodeID []byte, seq uint64) crypto.SealContext {
	return crypto.SealContext{Purpose: PurposeNodeExtCreds, NetworkID: networkID, RecipientID: nodeID, Generation: seq}
}

// SealNodeExtCreds encodes o (which must pass extsub.Validate) and seals it
// for the gateway node key pk (README §5.3).
func SealNodeExtCreds(rand io.Reader, pk crypto.BoxPublicKey, networkID, nodeID []byte, seq uint64, o *extsub.NodeExtOutbound) (NodeExtCredBox, error) {
	pt, err := extsub.Encode(o)
	if err != nil {
		return NodeExtCredBox{}, err
	}
	box, err := crypto.Seal(rand, pk, NodeExtCredsContext(networkID, nodeID, seq), pt)
	clear(pt)
	if err != nil {
		return NodeExtCredBox{}, err
	}
	return NodeExtCredBox{ResourceID: bytes.Clone(o.ResourceID), SeatIdx: o.SeatIdx, Box: box}, nil
}

// OpenNodeExtCreds opens one NodeExtCredBox (README §6.5 steps 2-3): a failed
// open gives node_ext_creds_open_failed; a plaintext that is not a canonical
// NodeExtOutbound of version 1 for the box's (ResourceID, SeatIdx) gives
// bad_node_ext_creds.
func OpenNodeExtCreds(sk []byte, x *NodeExtCredBox, networkID, nodeID []byte, seq uint64) (*extsub.NodeExtOutbound, error) {
	pt, err := openBox(sk, x.Box, NodeExtCredsContext(networkID, nodeID, seq))
	if err != nil {
		return nil, failf(CodeNodeExtCredsOpenFailed, err.Error())
	}
	defer clear(pt)
	var o extsub.NodeExtOutbound
	if err := extsub.Decode(pt, &o); err != nil {
		return nil, failf(CodeBadNodeExtCreds, err.Error())
	}
	if !bytes.Equal(o.ResourceID, x.ResourceID) || o.SeatIdx != x.SeatIdx {
		return nil, failf(CodeBadNodeExtCreds, "resource or seat differs from the box entry")
	}
	return &o, nil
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

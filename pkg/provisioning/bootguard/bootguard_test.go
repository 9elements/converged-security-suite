package bootguard

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/linuxboot/fiano/pkg/intel/metadata/cbnt"
	bootpolicy "github.com/linuxboot/fiano/pkg/intel/metadata/cbnt/bootpolicy"
	"github.com/stretchr/testify/require"
)

// newCBnTBPM builds a CBnT boot policy manifest whose single SE element
// passes every check in SaneBPMSecurityProps that does not depend on the
// TXT element, signs it with SignBPM as bg-prov does, and parses the result
// back through NewBPM, the same way bg-suite reads a BPM out of an image.
func newCBnTBPM(t *testing.T, txt *bootpolicy.TXT) *BootGuard {
	t.Helper()

	m, err := bootpolicy.NewManifest(cbnt.Version20)
	require.NoError(t, err)
	bpm, ok := m.(*bootpolicy.ManifestCBnT)
	require.True(t, ok)

	s, err := bootpolicy.NewSE(cbnt.Version20)
	require.NoError(t, err)
	se, ok := s.(*bootpolicy.SECBnT)
	require.True(t, ok)
	// DMA protection (bit 0) and authority measurement into PCR7 (bit 2).
	se.Flags = 0x05
	se.PBETValue = 0x0f
	se.IBBSegments = append(se.IBBSegments, *bootpolicy.NewIBBSegment())
	se.Rehash()

	bpm.SE = append(bpm.SE, *se)
	bpm.TXTE = txt
	bpm.Rehash()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	unsigned := &BootGuard{Version: cbnt.Version20, VData: VersionedData{CBNTbpm: bpm}}
	signed, err := unsigned.SignBPM("RSASSA", "SHA256", key)
	require.NoError(t, err)

	b, err := NewBPM(bytes.NewReader(signed))
	require.NoError(t, err)
	return b
}

func TestSaneBPMSecurityPropsWithoutTXTElement(t *testing.T) {
	b := newCBnTBPM(t, nil)
	require.Nil(t, b.VData.CBNTbpm.TXTE)

	secure, err := b.SaneBPMSecurityProps()
	require.NoError(t, err)
	require.True(t, secure)
}

func TestStrictSaneBPMSecurityPropsWithoutTXTElement(t *testing.T) {
	b := newCBnTBPM(t, nil)
	require.Nil(t, b.VData.CBNTbpm.TXTE)

	secure, warn, err := b.StrictSaneBPMSecurityProps()
	require.NoError(t, err)
	require.True(t, secure)
	require.Contains(t, warn, "S-ACM memory scrubbing should be used over the BIOS")
}

func TestSaneBPMSecurityPropsWithTXTElement(t *testing.T) {
	txt := bootpolicy.NewTXT()
	b := newCBnTBPM(t, txt)
	require.NotNil(t, b.VData.CBNTbpm.TXTE)

	secure, err := b.SaneBPMSecurityProps()
	require.NoError(t, err)
	require.True(t, secure)

	// Bit 9 set: S-ACM is not requested to extend static PCRs.
	txt = bootpolicy.NewTXT()
	txt.ControlFlags = 1 << 9
	b = newCBnTBPM(t, txt)

	secure, err = b.SaneBPMSecurityProps()
	require.EqualError(t, err, "S-ACM shall always extend static PCRs")
	require.False(t, secure)
}

func TestStrictSaneBPMSecurityPropsWithTXTElement(t *testing.T) {
	txt := bootpolicy.NewTXT()
	txt.ControlFlags = bootpolicy.TXTControlFlags(bootpolicy.MemoryScrubbingPolicySACM) << 5
	b := newCBnTBPM(t, txt)

	secure, warn, err := b.StrictSaneBPMSecurityProps()
	require.NoError(t, err)
	require.True(t, secure)
	require.NotContains(t, warn, "S-ACM memory scrubbing should be used over the BIOS")
}

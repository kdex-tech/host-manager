package utils_test

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/kdex-tech/host-manager/internal/utils"
	. "github.com/onsi/gomega"
)

func TestReadAllLimited(t *testing.T) {
	g := NewWithT(t)

	got, err := utils.ReadAllLimited(strings.NewReader("12345678"), 8)
	g.Expect(err).NotTo(HaveOccurred(), "content of exactly the limit")
	g.Expect(string(got)).To(Equal("12345678"))

	_, err = utils.ReadAllLimited(strings.NewReader("123456789"), 8)
	g.Expect(errors.Is(err, utils.ErrTooLarge)).To(BeTrue(), "content one past the limit = %v", err)

	// It stops at one past the limit rather than reading on.
	r := bytes.NewReader(make([]byte, 1<<20))
	_, err = utils.ReadAllLimited(r, 8)
	g.Expect(errors.Is(err, utils.ErrTooLarge)).To(BeTrue())
	g.Expect(r.Len()).To(Equal(1<<20 - 9))

	boom := errors.New("boom")
	_, err = utils.ReadAllLimited(io.MultiReader(strings.NewReader("12"), iotest.ErrReader(boom)), 8)
	g.Expect(errors.Is(err, boom)).To(BeTrue(), "a read error = %v", err)
}

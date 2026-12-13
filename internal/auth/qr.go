package auth

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
)

// ErrQRPayloadTooLarge is returned when data exceeds QR Code Version 15 (EC Level M) capacity.
var ErrQRPayloadTooLarge = errors.New("QR code payload exceeds maximum supported length")

type qrVersionSpec struct {
	version    int
	ecPerBlock int
	g1Blocks   int
	g1DataCW   int
	g2Blocks   int
	g2DataCW   int
	align      []int
}

// ISO/IEC 18004 Table 9 & Annex E specifications for Error Correction Level M (Versions 1..15).
var qrVersionsM = []qrVersionSpec{
	{1, 10, 1, 16, 0, 0, nil},
	{2, 16, 1, 28, 0, 0, []int{6, 18}},
	{3, 26, 1, 44, 0, 0, []int{6, 22}},
	{4, 18, 2, 32, 0, 0, []int{6, 26}},
	{5, 24, 2, 43, 0, 0, []int{6, 30}},
	{6, 16, 4, 27, 0, 0, []int{6, 34}},
	{7, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{8, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{9, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{10, 26, 4, 43, 1, 44, []int{6, 28, 50}},
	{11, 30, 1, 50, 4, 51, []int{6, 30, 54}},
	{12, 22, 6, 36, 2, 37, []int{6, 32, 58}},
	{13, 22, 8, 37, 1, 38, []int{6, 34, 62}},
	{14, 24, 4, 40, 5, 41, []int{6, 26, 46, 66}},
	{15, 24, 5, 41, 5, 42, []int{6, 26, 48, 70}},
}

func (s qrVersionSpec) size() int {
	return 17 + 4*s.version
}

func (s qrVersionSpec) totalDataCW() int {
	return s.g1Blocks*s.g1DataCW + s.g2Blocks*s.g2DataCW
}

func (s qrVersionSpec) countBits() int {
	if s.version < 10 {
		return 8
	}
	return 16
}

// EncodeQRDataURI encodes text as an ISO/IEC 18004 QR Code (EC Level M) PNG data URI.
func EncodeQRDataURI(text string, modulePx int) (string, error) {
	pngBytes, err := EncodeQRPNG(text, modulePx)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes), nil
}

// EncodeQRPNG renders text as a monochrome PNG QR code with a 4-module quiet zone.
func EncodeQRPNG(text string, modulePx int) ([]byte, error) {
	if modulePx <= 0 {
		modulePx = 5
	}
	matrix, err := EncodeQRMatrix([]byte(text))
	if err != nil {
		return nil, err
	}

	const quiet = 4
	n := len(matrix)
	imgSize := (n + 2*quiet) * modulePx
	img := image.NewGray(image.Rect(0, 0, imgSize, imgSize))

	// Fill entire canvas (including 4-module quiet zone) with white.
	for i := range img.Pix {
		img.Pix[i] = 255
	}

	black := color.Gray{Y: 0}
	for r := range n {
		for c := range n {
			if !matrix[r][c] {
				continue
			}
			y0 := (r + quiet) * modulePx
			x0 := (c + quiet) * modulePx
			for dy := range modulePx {
				for dx := range modulePx {
					img.SetGray(x0+dx, y0+dy, black)
				}
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("encode QR PNG: %w", err)
	}
	return buf.Bytes(), nil
}

// EncodeQRMatrix builds an ISO/IEC 18004 Model 2 QR code matrix (Byte mode, EC Level M).
func EncodeQRMatrix(data []byte) ([][]bool, error) {
	spec, ok := selectQRVersion(len(data))
	if !ok {
		return nil, ErrQRPayloadTooLarge
	}

	codewords := buildInterleavedCodewords(spec, data)
	size := spec.size()

	base := makeBoolMatrix(size)
	isFunc := makeBoolMatrix(size)

	drawFunctionPatterns(spec, base, isFunc)
	drawCodewords(base, isFunc, codewords)

	var bestMatrix [][]bool
	bestPenalty := -1
	for mask := range 8 {
		candidate := cloneBoolMatrix(base)
		applyMask(candidate, isFunc, mask)
		drawFormatBits(candidate, mask)
		p := computePenalty(candidate)
		if bestPenalty < 0 || p < bestPenalty {
			bestPenalty = p
			bestMatrix = candidate
		}
	}
	return bestMatrix, nil
}

func selectQRVersion(dataLen int) (qrVersionSpec, bool) {
	for _, spec := range qrVersionsM {
		maxBytes := (spec.totalDataCW()*8 - 4 - spec.countBits()) / 8
		if dataLen <= maxBytes {
			return spec, true
		}
	}
	return qrVersionSpec{}, false
}

func buildInterleavedCodewords(spec qrVersionSpec, data []byte) []byte {
	totalDataCW := spec.totalDataCW()
	totalDataBits := totalDataCW * 8

	var bits []uint8
	appendBits := func(val, length int) {
		for i := length - 1; i >= 0; i-- {
			bits = append(bits, uint8((val>>i)&1))
		}
	}

	// Byte mode indicator (0100), character count, and payload bytes.
	appendBits(0b0100, 4)
	appendBits(len(data), spec.countBits())
	for _, b := range data {
		appendBits(int(b), 8)
	}

	// Terminator (up to 4 zero bits) and pad to byte boundary.
	term := totalDataBits - len(bits)
	if term > 4 {
		term = 4
	}
	for range term {
		bits = append(bits, 0)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, 0)
	}

	dataCW := make([]byte, 0, totalDataCW)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := range 8 {
			b = (b << 1) | bits[i+j]
		}
		dataCW = append(dataCW, b)
	}

	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(dataCW) < totalDataCW; i++ {
		dataCW = append(dataCW, padBytes[i&1])
	}

	gen := rsGeneratorPoly(spec.ecPerBlock)
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, 0, numBlocks)
	ecBlocks := make([][]byte, 0, numBlocks)

	offset := 0
	for range spec.g1Blocks {
		blk := dataCW[offset : offset+spec.g1DataCW]
		offset += spec.g1DataCW
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}
	for range spec.g2Blocks {
		blk := dataCW[offset : offset+spec.g2DataCW]
		offset += spec.g2DataCW
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, rsRemainder(blk, gen))
	}

	maxDataLen := spec.g1DataCW
	if spec.g2Blocks > 0 && spec.g2DataCW > maxDataLen {
		maxDataLen = spec.g2DataCW
	}

	result := make([]byte, 0, totalDataCW+numBlocks*spec.ecPerBlock)
	for i := range maxDataLen {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				result = append(result, blk[i])
			}
		}
	}
	for i := range spec.ecPerBlock {
		for _, ec := range ecBlocks {
			result = append(result, ec[i])
		}
	}
	return result
}

func gfMul(x, y byte) byte {
	var z byte
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x1D)
		z ^= ((y >> i) & 1) * x
	}
	return z
}

func rsGeneratorPoly(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range degree {
			result[j] = gfMul(result[j], root)
			if j+1 < degree {
				result[j] ^= result[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return result
}

func rsRemainder(data, gen []byte) []byte {
	rem := make([]byte, len(gen))
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[len(rem)-1] = 0
		for i := range gen {
			rem[i] ^= gfMul(gen[i], factor)
		}
	}
	return rem
}

func drawFunctionPatterns(spec qrVersionSpec, m, isFunc [][]bool) {
	size := spec.size()
	setFunc := func(r, c int, dark bool) {
		m[r][c] = dark
		isFunc[r][c] = true
	}

	// Timing patterns.
	for i := range size {
		setFunc(6, i, i%2 == 0)
		setFunc(i, 6, i%2 == 0)
	}

	// Three finder patterns + 1-module white separators.
	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= size || c < 0 || c >= size {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					dist := maxInt(absInt(dr-3), absInt(dc-3))
					dark = dist != 2
				}
				setFunc(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, size-7)
	drawFinder(size-7, 0)

	// Alignment patterns (Versions >= 2).
	for _, r0 := range spec.align {
		for _, c0 := range spec.align {
			if (r0 == 6 && c0 == 6) || (r0 == 6 && c0 == size-7) || (r0 == size-7 && c0 == 6) {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dist := maxInt(absInt(dr), absInt(dc))
					setFunc(r0+dr, c0+dc, dist != 1)
				}
			}
		}
	}

	// Reserve format info cells and set dark module at (size-8, 8).
	for i := range 9 {
		isFunc[8][i] = true
		isFunc[i][8] = true
	}
	for i := range 8 {
		isFunc[8][size-1-i] = true
		isFunc[size-1-i][8] = true
	}
	setFunc(size-8, 8, true)

	// Version information blocks (Versions >= 7).
	if spec.version >= 7 {
		rem := spec.version
		for range 12 {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := (spec.version << 12) | rem
		for i := range 18 {
			dark := ((bits >> i) & 1) != 0
			a := size - 11 + (i % 3)
			b := i / 3
			setFunc(b, a, dark)
			setFunc(a, b, dark)
		}
	}
}

func drawCodewords(m, isFunc [][]bool, codewords []byte) {
	size := len(m)
	bitIdx := 0
	totalBits := len(codewords) * 8

	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := range size {
			for j := range 2 {
				col := right - j
				upward := ((right + 1) & 2) == 0
				row := vert
				if upward {
					row = size - 1 - vert
				}
				if !isFunc[row][col] {
					if bitIdx < totalBits {
						m[row][col] = ((codewords[bitIdx>>3] >> (7 - (bitIdx & 7))) & 1) != 0
					}
					bitIdx++
				}
			}
		}
	}
}

func applyMask(m, isFunc [][]bool, mask int) {
	size := len(m)
	for r := range size {
		for c := range size {
			if isFunc[r][c] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (r+c)%2 == 0
			case 1:
				invert = r%2 == 0
			case 2:
				invert = c%3 == 0
			case 3:
				invert = (r+c)%3 == 0
			case 4:
				invert = (r/2+c/3)%2 == 0
			case 5:
				invert = (r*c)%2+(r*c)%3 == 0
			case 6:
				invert = ((r*c)%2+(r*c)%3)%2 == 0
			case 7:
				invert = ((r+c)%2+(r*c)%3)%2 == 0
			}
			if invert {
				m[r][c] = !m[r][c]
			}
		}
	}
}

func drawFormatBits(m [][]bool, mask int) {
	// EC Level M = 0b00.
	data := (0b00 << 3) | mask
	rem := data
	for range 10 {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := ((data << 10) | rem) ^ 0x5412

	size := len(m)
	// First copy around top-left finder.
	for i := range 6 {
		m[i][8] = ((bits >> i) & 1) != 0
	}
	m[7][8] = ((bits >> 6) & 1) != 0
	m[8][8] = ((bits >> 7) & 1) != 0
	m[8][7] = ((bits >> 8) & 1) != 0
	for i := 9; i < 15; i++ {
		m[8][14-i] = ((bits >> i) & 1) != 0
	}

	// Second copy split across top-right and bottom-left.
	for i := range 8 {
		m[8][size-1-i] = ((bits >> i) & 1) != 0
	}
	for i := 8; i < 15; i++ {
		m[size-15+i][8] = ((bits >> i) & 1) != 0
	}
	m[size-8][8] = true
}

func computePenalty(m [][]bool) int {
	size := len(m)
	penalty := 0

	// Rule 1: adjacent modules in row/column with same color.
	for r := range size {
		runColor := m[r][0]
		runLen := 1
		for c := 1; c < size; c++ {
			if m[r][c] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[r][c]
				runLen = 1
			}
		}
	}
	for c := range size {
		runColor := m[0][c]
		runLen := 1
		for r := 1; r < size; r++ {
			if m[r][c] == runColor {
				runLen++
				if runLen == 5 {
					penalty += 3
				} else if runLen > 5 {
					penalty++
				}
			} else {
				runColor = m[r][c]
				runLen = 1
			}
		}
	}

	// Rule 2: 2x2 blocks of same color.
	for r := range size - 1 {
		for c := range size - 1 {
			v := m[r][c]
			if v == m[r][c+1] && v == m[r+1][c] && v == m[r+1][c+1] {
				penalty += 3
			}
		}
	}

	// Rule 3: finder-like patterns 10111010000 or 00001011101.
	for r := range size {
		for c := 0; c <= size-11; c++ {
			if matchesFinderLikeRow(m, r, c) {
				penalty += 40
			}
		}
	}
	for c := range size {
		for r := 0; r <= size-11; r++ {
			if matchesFinderLikeCol(m, r, c) {
				penalty += 40
			}
		}
	}

	// Rule 4: balance of dark vs light modules.
	dark := 0
	for r := range size {
		for c := range size {
			if m[r][c] {
				dark++
			}
		}
	}
	total := size * size
	k := absInt(dark*20-total*10) / total
	penalty += k * 10
	return penalty
}

func matchesFinderLikeRow(m [][]bool, r, c int) bool {
	p1 := m[r][c] && !m[r][c+1] && m[r][c+2] && m[r][c+3] && m[r][c+4] && !m[r][c+5] && m[r][c+6] &&
		!m[r][c+7] && !m[r][c+8] && !m[r][c+9] && !m[r][c+10]
	p2 := !m[r][c] && !m[r][c+1] && !m[r][c+2] && !m[r][c+3] &&
		m[r][c+4] && !m[r][c+5] && m[r][c+6] && m[r][c+7] && m[r][c+8] && !m[r][c+9] && m[r][c+10]
	return p1 || p2
}

func matchesFinderLikeCol(m [][]bool, r, c int) bool {
	p1 := m[r][c] && !m[r+1][c] && m[r+2][c] && m[r+3][c] && m[r+4][c] && !m[r+5][c] && m[r+6][c] &&
		!m[r+7][c] && !m[r+8][c] && !m[r+9][c] && !m[r+10][c]
	p2 := !m[r][c] && !m[r+1][c] && !m[r+2][c] && !m[r+3][c] &&
		m[r+4][c] && !m[r+5][c] && m[r+6][c] && m[r+7][c] && m[r+8][c] && !m[r+9][c] && m[r+10][c]
	return p1 || p2
}

func makeBoolMatrix(size int) [][]bool {
	m := make([][]bool, size)
	for i := range size {
		m[i] = make([]bool, size)
	}
	return m
}

func cloneBoolMatrix(src [][]bool) [][]bool {
	dst := make([][]bool, len(src))
	for i := range src {
		dst[i] = append([]bool(nil), src[i]...)
	}
	return dst
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

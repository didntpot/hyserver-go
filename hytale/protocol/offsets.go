package protocol

type OffsetTable struct {
	offsets  [8]int32
	count    int
	varStart int
	varOff   int32
}

func NewOffsetTable(count, varStart int) OffsetTable {
	var t OffsetTable
	t.count = count
	t.varStart = varStart
	for i := 0; i < 8; i++ {
		t.offsets[i] = -1
	}
	return t
}

func (t *OffsetTable) Count() int    { return t.count }
func (t *OffsetTable) VarStart() int { return t.varStart }

func (t *OffsetTable) Abs(i int) int {
	if i >= t.count || t.offsets[i] < 0 {
		return -1
	}
	return t.varStart + int(t.offsets[i])
}

func (t *OffsetTable) SetOffset(i int, size int) {
	t.offsets[i] = t.varOff
	t.varOff += int32(size)
}

func (t *OffsetTable) Skip(i int) {
	t.offsets[i] = -1
}

func (t *OffsetTable) ReadFrom(r *Reader) {
	for i := 0; i < t.count; i++ {
		r.Int32LE(&t.offsets[i])
	}
}

func (t *OffsetTable) WriteTo(w *Writer) {
	for i := 0; i < t.count; i++ {
		w.Int32LE(&t.offsets[i])
	}
}

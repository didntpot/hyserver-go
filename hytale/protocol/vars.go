package protocol

// Vars ...
type Vars struct {
	offsets  *OffsetTable
	nullBits *NullBits
	fields   []varField
}

type varField struct {
	index int
	bit   uint8
	read  func(IO)
	write func(IO)
	isSet bool
	size  int
	isOpt bool
}

// NewVars ...
func NewVars(offsets *OffsetTable, nullBits *NullBits, count, start int) *Vars {
	*offsets = NewOffsetTable(count, start)
	*nullBits = 0
	return &Vars{
		offsets:  offsets,
		nullBits: nullBits,
		fields:   make([]varField, 0, count),
	}
}

// OptASCII ...
func (v *Vars) OptASCII(i int, bit uint8, val *Optional[string]) {
	isSet := val.Set()
	if isSet {
		v.nullBits.Set(bit)
		v.offsets.SetOffset(i, VarStringSize(val.Get()))
	} else {
		v.offsets.Skip(i)
	}

	v.fields = append(v.fields, varField{
		index: i,
		bit:   bit,
		isSet: isSet,
		isOpt: true,
		read: func(io IO) {
			if v.nullBits.Has(bit) {
				s := val.Get()
				io.VarASCII(&s)
				*val = Option(s)
			}
		},
		write: func(io IO) {
			if isSet {
				s := val.Get()
				io.VarASCII(&s)
			}
		},
	})
}

// OptString ...
func (v *Vars) OptString(i int, bit uint8, val *Optional[string]) {
	isSet := val.Set()
	if isSet {
		v.nullBits.Set(bit)
		v.offsets.SetOffset(i, VarStringSize(val.Get()))
	} else {
		v.offsets.Skip(i)
	}

	v.fields = append(v.fields, varField{
		index: i,
		bit:   bit,
		isSet: isSet,
		isOpt: true,
		read: func(io IO) {
			if v.nullBits.Has(bit) {
				s := val.Get()
				io.VarString(&s)
				*val = Option(s)
			}
		},
		write: func(io IO) {
			if isSet {
				s := val.Get()
				io.VarString(&s)
			}
		},
	})
}

// OptBytes ...
func (v *Vars) OptBytes(i int, bit uint8, val *Optional[[]byte]) {
	isSet := val.Set()
	if isSet {
		v.nullBits.Set(bit)
		v.offsets.SetOffset(i, VarIntSize(len(val.Get()))+len(val.Get()))
	} else {
		v.offsets.Skip(i)
	}

	v.fields = append(v.fields, varField{
		index: i,
		bit:   bit,
		isSet: isSet,
		isOpt: true,
		read: func(io IO) {
			if v.nullBits.Has(bit) {
				b := val.Get()
				io.ByteSlice(&b)
				*val = Option(b)
			}
		},
		write: func(io IO) {
			if isSet {
				b := val.Get()
				io.ByteSlice(&b)
			}
		},
	})
}

// ReqString ...
func (v *Vars) ReqString(i int, val *string) {
	v.offsets.SetOffset(i, VarStringSize(*val))

	v.fields = append(v.fields, varField{
		index: i,
		isSet: true,
		isOpt: false,
		read: func(io IO) {
			io.VarASCII(val)
		},
		write: func(io IO) {
			io.VarASCII(val)
		},
	})
}

// Skip ...
func (v *Vars) Skip(i int) {
	v.offsets.Skip(i)
}

// Marshal ...
func (v *Vars) Marshal(r IO) {
	for _, f := range v.fields {
		if abs := v.offsets.Abs(f.index); abs >= 0 {
			switch r.(type) {
			case *Reader:
				at := r.(*Reader).At(abs)
				f.read(at)
			case *Writer:
				f.write(r)
			}
		}
	}
}

// VarStringSize ...
func VarStringSize(s string) int {
	return VarIntSize(len(s)) + len(s)
}

// VarIntSize ...
func VarIntSize(v int) int {
	if v < 0x80 {
		return 1
	}
	if v < 0x4000 {
		return 2
	}
	if v < 0x200000 {
		return 3
	}
	if v < 0x10000000 {
		return 4
	}
	return 5
}

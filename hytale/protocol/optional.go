package protocol

// Optional ...
type Optional[T any] struct {
	set bool
	val T
}

// Option ...
func Option[T any](val T) Optional[T] {
	return Optional[T]{set: true, val: val}
}

// Value ...
func (o Optional[T]) Value() (T, bool) {
	return o.val, o.set
}

// Set ...
func (o Optional[T]) Set() bool {
	return o.set
}

// Get ...
func (o Optional[T]) Get() T {
	return o.val
}

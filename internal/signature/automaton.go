package signature

// automaton is an Aho-Corasick matcher over lower-cased text. It finds which
// of many literals occur in a string in a single pass, which lets the engine
// skip nearly every rule without evaluating it.
type automaton struct {
	class [256]uint16 // byte to column
	width int
	next  []int32 // states x width
	out   [][]int32
}

func newAutomaton(literals []string) *automaton {
	a := &automaton{width: 1} // column 0: bytes that appear in no literal
	for _, l := range literals {
		for i := 0; i < len(l); i++ {
			if a.class[l[i]] == 0 {
				a.class[l[i]] = uint16(a.width)
				a.width++
			}
		}
	}
	newState := func() int32 {
		for i := 0; i < a.width; i++ {
			a.next = append(a.next, -1)
		}
		a.out = append(a.out, nil)
		return int32(len(a.out) - 1)
	}
	newState()
	for id, l := range literals {
		s := int32(0)
		for i := 0; i < len(l); i++ {
			at := int(s)*a.width + int(a.class[l[i]])
			if a.next[at] < 0 {
				n := newState()
				a.next[at] = n
			}
			s = a.next[at]
		}
		a.out[s] = append(a.out[s], int32(id))
	}
	fail := make([]int32, len(a.out))
	queue := make([]int32, 0, len(a.out))
	for c := 0; c < a.width; c++ {
		if n := a.next[c]; n > 0 {
			queue = append(queue, n)
		} else {
			a.next[c] = 0
		}
	}
	for i := 0; i < len(queue); i++ {
		s := queue[i]
		a.out[s] = append(a.out[s], a.out[fail[s]]...)
		for c := 0; c < a.width; c++ {
			at := int(s)*a.width + c
			viaFail := a.next[int(fail[s])*a.width+c]
			if n := a.next[at]; n >= 0 {
				fail[n] = viaFail
				queue = append(queue, n)
			} else {
				a.next[at] = viaFail
			}
		}
	}
	return a
}

// scan calls hit for every literal occurrence in s.
func (a *automaton) scan(s string, hit func(id int32)) {
	state := int32(0)
	for i := 0; i < len(s); i++ {
		state = a.next[int(state)*a.width+int(a.class[s[i]])]
		for _, id := range a.out[state] {
			hit(id)
		}
	}
}

package pac

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Values are plain Go values: string, float64, bool, nil (null), undefined,
// *array, *closure and builtin.
type value any

type undefinedT struct{}

var undefined value = undefinedT{}

type array struct{ elems []value }

type closure struct {
	fn  *funcDef
	env *scope
}

type builtin func(m *machine, args []value) (value, error)

// Limits on one evaluation. A real PAC file uses a few hundred steps; the
// budget leaves room for a long domain list walked in a loop, and stops an
// endless loop within milliseconds.
const (
	maxSteps     = 1_000_000
	maxCallDepth = 64
	maxString    = 64 << 10
	maxArray     = 10_000
)

var (
	errBudget = errors.New("pac: script ran too long (step budget exhausted)")
	errDepth  = errors.New("pac: calls nested too deeply")
)

type scope struct {
	vars   map[string]value
	parent *scope
}

func newScope(parent *scope) *scope { return &scope{vars: map[string]value{}, parent: parent} }

func (s *scope) lookup(name string) (*scope, bool) {
	for c := s; c != nil; c = c.parent {
		if _, ok := c.vars[name]; ok {
			return c, true
		}
	}
	return nil, false
}

type machine struct {
	steps int
	depth int
	env   *Env
}

func (m *machine) tick() error {
	m.steps++
	if m.steps > maxSteps {
		return errBudget
	}
	if m.steps%1024 == 0 && m.env.ctx != nil {
		return m.env.ctx.Err()
	}
	return nil
}

type ctl int

const (
	ctlNone ctl = iota
	ctlReturn
	ctlBreak
	ctlContinue
)

func (m *machine) execList(list []stmt, sc *scope) (ctl, value, error) {
	for _, s := range list {
		c, v, err := m.exec(s, sc)
		if err != nil || c != ctlNone {
			return c, v, err
		}
	}
	return ctlNone, nil, nil
}

func (m *machine) exec(s stmt, sc *scope) (ctl, value, error) {
	if err := m.tick(); err != nil {
		return ctlNone, nil, err
	}
	switch s := s.(type) {
	case emptyStmt:
		return ctlNone, nil, nil
	case funcDecl:
		// Hoisted when the enclosing body starts (declare); nothing to do here.
		return ctlNone, nil, nil
	case varDecl:
		for i, name := range s.names {
			if s.inits[i] == nil {
				if _, ok := sc.vars[name]; !ok {
					sc.vars[name] = undefined
				}
				continue
			}
			v, err := m.eval(s.inits[i], sc)
			if err != nil {
				return ctlNone, nil, err
			}
			sc.vars[name] = v
		}
		return ctlNone, nil, nil
	case exprStmt:
		_, err := m.eval(s.x, sc)
		return ctlNone, nil, err
	case blockStmt:
		return m.execList(s.body, sc)
	case ifStmt:
		c, err := m.eval(s.cond, sc)
		if err != nil {
			return ctlNone, nil, err
		}
		if truthy(c) {
			return m.exec(s.then, sc)
		}
		if s.els != nil {
			return m.exec(s.els, sc)
		}
		return ctlNone, nil, nil
	case returnStmt:
		if s.x == nil {
			return ctlReturn, undefined, nil
		}
		v, err := m.eval(s.x, sc)
		return ctlReturn, v, err
	case breakStmt:
		return ctlBreak, nil, nil
	case continueStmt:
		return ctlContinue, nil, nil
	case forStmt:
		if s.init != nil {
			if _, _, err := m.exec(s.init, sc); err != nil {
				return ctlNone, nil, err
			}
		}
		for {
			if s.cond != nil {
				c, err := m.eval(s.cond, sc)
				if err != nil {
					return ctlNone, nil, err
				}
				if !truthy(c) {
					return ctlNone, nil, nil
				}
			}
			c, v, err := m.exec(s.body, sc)
			if err != nil || c == ctlReturn {
				return c, v, err
			}
			if c == ctlBreak {
				return ctlNone, nil, nil
			}
			if s.post != nil {
				if _, err := m.eval(s.post, sc); err != nil {
					return ctlNone, nil, err
				}
			}
		}
	case whileStmt:
		first := s.doFirst
		for {
			if !first {
				c, err := m.eval(s.cond, sc)
				if err != nil {
					return ctlNone, nil, err
				}
				if !truthy(c) {
					return ctlNone, nil, nil
				}
			}
			first = false
			c, v, err := m.exec(s.body, sc)
			if err != nil || c == ctlReturn {
				return c, v, err
			}
			if c == ctlBreak {
				return ctlNone, nil, nil
			}
		}
	}
	return ctlNone, nil, fmt.Errorf("pac: unsupported statement %T", s)
}

// declare hoists the function declarations in a body into its scope, so a
// helper may be called above the line that defines it, as in JavaScript.
func declare(body []stmt, sc *scope) {
	for _, s := range body {
		if f, ok := s.(funcDecl); ok {
			sc.vars[f.fn.name] = &closure{fn: f.fn, env: sc}
		}
	}
}

func (m *machine) eval(e expr, sc *scope) (value, error) {
	if err := m.tick(); err != nil {
		return nil, err
	}
	switch e := e.(type) {
	case numLit:
		return e.v, nil
	case strLit:
		return e.v, nil
	case boolLit:
		return e.v, nil
	case nullLit:
		return nil, nil
	case undefLit:
		return undefined, nil
	case funcLit:
		return &closure{fn: e.fn, env: sc}, nil
	case identExp:
		if owner, ok := sc.lookup(e.name); ok {
			return owner.vars[e.name], nil
		}
		return nil, fmt.Errorf("pac: %s is not defined", e.name)
	case arrayLit:
		if len(e.elems) > maxArray {
			return nil, errors.New("pac: array too large")
		}
		a := &array{}
		for _, x := range e.elems {
			v, err := m.eval(x, sc)
			if err != nil {
				return nil, err
			}
			a.elems = append(a.elems, v)
		}
		return a, nil
	case memberEx:
		obj, err := m.eval(e.obj, sc)
		if err != nil {
			return nil, err
		}
		return property(obj, e.name)
	case indexEx:
		obj, err := m.eval(e.obj, sc)
		if err != nil {
			return nil, err
		}
		idx, err := m.eval(e.idx, sc)
		if err != nil {
			return nil, err
		}
		return index(obj, idx)
	case callEx:
		return m.call(e, sc)
	case unaryEx:
		x, err := m.eval(e.x, sc)
		if err != nil {
			return nil, err
		}
		switch e.op {
		case "!":
			return !truthy(x), nil
		case "-":
			return -toNumber(x), nil
		case "+":
			return toNumber(x), nil
		case "typeof":
			return typeOf(x), nil
		}
	case binaryEx:
		return m.binary(e, sc)
	case condEx:
		c, err := m.eval(e.c, sc)
		if err != nil {
			return nil, err
		}
		if truthy(c) {
			return m.eval(e.a, sc)
		}
		return m.eval(e.b, sc)
	case assignEx:
		v, err := m.eval(e.value, sc)
		if err != nil {
			return nil, err
		}
		if e.op != "=" {
			old, err := m.eval(e.target, sc)
			if err != nil {
				return nil, err
			}
			if v, err = arith(e.op[:1], old, v); err != nil {
				return nil, err
			}
		}
		return v, m.store(e.target, v, sc)
	case updateEx:
		old, err := m.eval(e.target, sc)
		if err != nil {
			return nil, err
		}
		n := toNumber(old)
		nv := n + 1
		if e.op == "--" {
			nv = n - 1
		}
		if err := m.store(e.target, nv, sc); err != nil {
			return nil, err
		}
		if e.prefix {
			return nv, nil
		}
		return n, nil
	}
	return nil, fmt.Errorf("pac: unsupported expression %T", e)
}

func (m *machine) store(target expr, v value, sc *scope) error {
	switch t := target.(type) {
	case identExp:
		if owner, ok := sc.lookup(t.name); ok {
			owner.vars[t.name] = v
			return nil
		}
		// Assigning an undeclared name makes a global, as in sloppy-mode
		// JavaScript; the global scope is the script's own.
		root := sc
		for root.parent != nil {
			root = root.parent
		}
		root.vars[t.name] = v
		return nil
	case indexEx:
		obj, err := m.eval(t.obj, sc)
		if err != nil {
			return err
		}
		a, ok := obj.(*array)
		if !ok {
			return errors.New("pac: can only assign into arrays")
		}
		idx, err := m.eval(t.idx, sc)
		if err != nil {
			return err
		}
		f := toNumber(idx)
		if f < 0 || f != math.Trunc(f) || f >= maxArray {
			return errors.New("pac: bad array index")
		}
		i := int(f)
		for len(a.elems) <= i {
			a.elems = append(a.elems, undefined)
		}
		a.elems[i] = v
		return nil
	}
	return errors.New("pac: cannot assign to this expression")
}

func (m *machine) binary(e binaryEx, sc *scope) (value, error) {
	l, err := m.eval(e.l, sc)
	if err != nil {
		return nil, err
	}
	switch e.op {
	case "&&":
		if !truthy(l) {
			return l, nil
		}
		return m.eval(e.r, sc)
	case "||":
		if truthy(l) {
			return l, nil
		}
		return m.eval(e.r, sc)
	}
	r, err := m.eval(e.r, sc)
	if err != nil {
		return nil, err
	}
	switch e.op {
	case "===":
		return strictEquals(l, r), nil
	case "!==":
		return !strictEquals(l, r), nil
	case "==":
		return looseEquals(l, r), nil
	case "!=":
		return !looseEquals(l, r), nil
	case "<", ">", "<=", ">=":
		ls, lok := l.(string)
		rs, rok := r.(string)
		if lok && rok {
			c := strings.Compare(ls, rs)
			return compare(e.op, float64(c), 0), nil
		}
		return compare(e.op, toNumber(l), toNumber(r)), nil
	}
	return arith(e.op, l, r)
}

func compare(op string, a, b float64) bool {
	switch op {
	case "<":
		return a < b
	case ">":
		return a > b
	case "<=":
		return a <= b
	}
	return a >= b
}

func arith(op string, l, r value) (value, error) {
	if op == "+" {
		_, ls := l.(string)
		_, rs := r.(string)
		if ls || rs {
			s := toString(l) + toString(r)
			if len(s) > maxString {
				return nil, errors.New("pac: string too long")
			}
			return s, nil
		}
		return toNumber(l) + toNumber(r), nil
	}
	a, b := toNumber(l), toNumber(r)
	switch op {
	case "-":
		return a - b, nil
	case "*":
		return a * b, nil
	case "/":
		return a / b, nil
	case "%":
		return math.Mod(a, b), nil
	}
	return nil, fmt.Errorf("pac: unsupported operator %s", op)
}

func (m *machine) call(e callEx, sc *scope) (value, error) {
	var args []value
	evalArgs := func() error {
		for _, a := range e.args {
			v, err := m.eval(a, sc)
			if err != nil {
				return err
			}
			args = append(args, v)
		}
		return nil
	}
	// A method call: obj.name(args).
	if mem, ok := e.callee.(memberEx); ok {
		obj, err := m.eval(mem.obj, sc)
		if err != nil {
			return nil, err
		}
		if err := evalArgs(); err != nil {
			return nil, err
		}
		v, err := method(obj, mem.name, args)
		if s, ok := v.(string); ok && len(s) > maxString {
			// s.replace("x", s) doubles a string without a "+".
			return nil, errors.New("pac: string too long")
		}
		return v, err
	}
	fn, err := m.eval(e.callee, sc)
	if err != nil {
		return nil, err
	}
	if err := evalArgs(); err != nil {
		return nil, err
	}
	return m.invoke(fn, args)
}

func (m *machine) invoke(fn value, args []value) (value, error) {
	m.depth++
	defer func() { m.depth-- }()
	if m.depth > maxCallDepth {
		return nil, errDepth
	}
	switch f := fn.(type) {
	case builtin:
		return f(m, args)
	case *closure:
		local := newScope(f.env)
		for i, p := range f.fn.params {
			if i < len(args) {
				local.vars[p] = args[i]
			} else {
				local.vars[p] = undefined
			}
		}
		declare(f.fn.body, local)
		c, v, err := m.execList(f.fn.body, local)
		if err != nil {
			return nil, err
		}
		if c == ctlReturn {
			return v, nil
		}
		return undefined, nil
	}
	return nil, fmt.Errorf("pac: %s is not a function", typeOf(fn))
}

func property(obj value, name string) (value, error) {
	switch o := obj.(type) {
	case string:
		if name == "length" {
			return float64(len(o)), nil
		}
	case *array:
		if name == "length" {
			return float64(len(o.elems)), nil
		}
	case nil, undefinedT:
		return nil, fmt.Errorf("pac: cannot read %s of %s", name, typeOf(obj))
	}
	return undefined, nil
}

func index(obj, idx value) (value, error) {
	f := toNumber(idx)
	switch o := obj.(type) {
	case *array:
		if f >= 0 && f == math.Trunc(f) && int(f) < len(o.elems) {
			return o.elems[int(f)], nil
		}
		if s, ok := idx.(string); ok && s == "length" {
			return float64(len(o.elems)), nil
		}
		return undefined, nil
	case string:
		if f >= 0 && f == math.Trunc(f) && int(f) < len(o) {
			return o[int(f) : int(f)+1], nil
		}
		return undefined, nil
	case nil, undefinedT:
		return nil, fmt.Errorf("pac: cannot index %s", typeOf(obj))
	}
	return undefined, nil
}

func argStr(args []value, i int) string {
	if i < len(args) {
		return toString(args[i])
	}
	return "undefined"
}

func argInt(args []value, i int, def int) int {
	if i >= len(args) || args[i] == undefined {
		return def
	}
	f := toNumber(args[i])
	if math.IsNaN(f) {
		return 0
	}
	return int(f)
}

func clamp(i, lo, hi int) int {
	if i < lo {
		return lo
	}
	if i > hi {
		return hi
	}
	return i
}

// method implements the string and array methods PAC files use.
func method(obj value, name string, args []value) (value, error) {
	switch o := obj.(type) {
	case string:
		n := len(o)
		switch name {
		case "toLowerCase":
			return strings.ToLower(o), nil
		case "toUpperCase":
			return strings.ToUpper(o), nil
		case "trim":
			return strings.TrimSpace(o), nil
		case "indexOf":
			from := clamp(argInt(args, 1, 0), 0, n)
			i := strings.Index(o[from:], argStr(args, 0))
			if i < 0 {
				return float64(-1), nil
			}
			return float64(i + from), nil
		case "lastIndexOf":
			return float64(strings.LastIndex(o, argStr(args, 0))), nil
		case "charAt":
			i := argInt(args, 0, 0)
			if i < 0 || i >= n {
				return "", nil
			}
			return o[i : i+1], nil
		case "substring":
			a := clamp(argInt(args, 0, 0), 0, n)
			b := clamp(argInt(args, 1, n), 0, n)
			if a > b {
				a, b = b, a
			}
			return o[a:b], nil
		case "substr":
			a := argInt(args, 0, 0)
			if a < 0 {
				a = max(n+a, 0)
			}
			a = clamp(a, 0, n)
			l := clamp(argInt(args, 1, n-a), 0, n-a)
			return o[a : a+l], nil
		case "slice":
			a := argInt(args, 0, 0)
			b := argInt(args, 1, n)
			if a < 0 {
				a += n
			}
			if b < 0 {
				b += n
			}
			a, b = clamp(a, 0, n), clamp(b, 0, n)
			if a > b {
				return "", nil
			}
			return o[a:b], nil
		case "startsWith":
			return strings.HasPrefix(o, argStr(args, 0)), nil
		case "endsWith":
			return strings.HasSuffix(o, argStr(args, 0)), nil
		case "split":
			if len(args) == 0 || args[0] == undefined {
				return &array{elems: []value{o}}, nil
			}
			parts := strings.Split(o, argStr(args, 0))
			if len(parts) > maxArray {
				return nil, errors.New("pac: array too large")
			}
			a := &array{}
			for _, p := range parts {
				a.elems = append(a.elems, p)
			}
			return a, nil
		case "replace":
			// A string pattern only (no regular expressions): the first match.
			return strings.Replace(o, argStr(args, 0), argStr(args, 1), 1), nil
		case "toString":
			return o, nil
		}
	case *array:
		switch name {
		case "indexOf":
			for i, v := range o.elems {
				if strictEquals(v, argOr(args, 0)) {
					return float64(i), nil
				}
			}
			return float64(-1), nil
		case "join":
			sep := ","
			if len(args) > 0 && args[0] != undefined {
				sep = toString(args[0])
			}
			s := joinArray(o, sep)
			if len(s) > maxString {
				return nil, errors.New("pac: string too long")
			}
			return s, nil
		case "push":
			if len(o.elems)+len(args) > maxArray {
				return nil, errors.New("pac: array too large")
			}
			o.elems = append(o.elems, args...)
			return float64(len(o.elems)), nil
		}
	case float64:
		if name == "toString" {
			return toString(o), nil
		}
	}
	return nil, fmt.Errorf("pac: %s has no method %s", typeOf(obj), name)
}

func argOr(args []value, i int) value {
	if i < len(args) {
		return args[i]
	}
	return undefined
}

func truthy(v value) bool {
	switch x := v.(type) {
	case nil, undefinedT:
		return false
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	}
	return true
}

func toNumber(v value) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case bool:
		if x {
			return 1
		}
		return 0
	case nil:
		return 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return math.NaN()
		}
		return f
	}
	return math.NaN()
}

func toString(v value) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e21 {
			return strconv.FormatFloat(x, 'f', -1, 64)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return "null"
	case undefinedT:
		return "undefined"
	case *array:
		return joinArray(x, ",")
	}
	return "function"
}

// joinArray is Array.prototype.join: null and undefined elements are empty.
// Bounded by maxArray elements, each bounded by maxString; callers check the
// result's length.
func joinArray(a *array, sep string) string {
	var b strings.Builder
	writeArray(&b, a, sep, 0)
	return b.String()
}

// writeArray stops once the output passes maxString (the caller then rejects
// it as too long) and does not descend more than a few levels, so an array
// that contains itself, or arrays nested to double in size at each level,
// cannot recurse for ever or build a huge string.
func writeArray(b *strings.Builder, a *array, sep string, depth int) {
	if depth > 4 {
		return
	}
	for i, e := range a.elems {
		if b.Len() > maxString {
			return
		}
		if i > 0 {
			b.WriteString(sep)
		}
		switch x := e.(type) {
		case nil, undefinedT:
		case *array:
			writeArray(b, x, ",", depth+1)
		default:
			b.WriteString(toString(x))
		}
	}
}

func typeOf(v value) string {
	switch v.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "boolean"
	case undefinedT:
		return "undefined"
	case *closure, builtin:
		return "function"
	}
	return "object"
}

func strictEquals(a, b value) bool {
	switch x := a.(type) {
	case *array:
		y, ok := b.(*array)
		return ok && x == y
	case *closure, builtin:
		return false
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	}
	return a == b
}

func looseEquals(a, b value) bool {
	an := a == nil || a == undefined
	bn := b == nil || b == undefined
	if an || bn {
		return an && bn
	}
	if typeOf(a) == typeOf(b) {
		return strictEquals(a, b)
	}
	_, aArr := a.(*array)
	_, bArr := b.(*array)
	if aArr || bArr {
		return toString(a) == toString(b)
	}
	return toNumber(a) == toNumber(b)
}

package pac

import "fmt"

// The syntax tree. Expressions and statements are separate interfaces so the
// parser cannot put one where the other belongs.

type expr interface{ isExpr() }
type stmt interface{ isStmt() }

type (
	numLit   struct{ v float64 }
	strLit   struct{ v string }
	boolLit  struct{ v bool }
	nullLit  struct{}
	undefLit struct{}
	identExp struct{ name string }
	arrayLit struct{ elems []expr }
	memberEx struct {
		obj  expr
		name string
	}
	indexEx struct{ obj, idx expr }
	callEx  struct {
		callee expr
		args   []expr
	}
	unaryEx struct {
		op string
		x  expr
	}
	binaryEx struct {
		op   string
		l, r expr
	}
	condEx   struct{ c, a, b expr }
	assignEx struct {
		op     string // "=", "+=", ...
		target expr   // identExp or indexEx
		value  expr
	}
	updateEx struct {
		op     string // "++" or "--"
		prefix bool
		target expr
	}
	funcLit struct{ fn *funcDef }
)

func (numLit) isExpr()   {}
func (strLit) isExpr()   {}
func (boolLit) isExpr()  {}
func (nullLit) isExpr()  {}
func (undefLit) isExpr() {}
func (identExp) isExpr() {}
func (arrayLit) isExpr() {}
func (memberEx) isExpr() {}
func (indexEx) isExpr()  {}
func (callEx) isExpr()   {}
func (unaryEx) isExpr()  {}
func (binaryEx) isExpr() {}
func (condEx) isExpr()   {}
func (assignEx) isExpr() {}
func (updateEx) isExpr() {}
func (funcLit) isExpr()  {}

type funcDef struct {
	name   string
	params []string
	body   []stmt
}

type (
	varDecl struct {
		names []string
		inits []expr // nil entries: declared without a value
	}
	exprStmt struct{ x expr }
	ifStmt   struct {
		cond      expr
		then, els stmt
	}
	returnStmt struct{ x expr }
	blockStmt  struct{ body []stmt }
	forStmt    struct {
		init       stmt // may be nil
		cond, post expr // may be nil
		body       stmt
	}
	whileStmt struct {
		cond    expr
		body    stmt
		doFirst bool
	}
	breakStmt    struct{}
	continueStmt struct{}
	funcDecl     struct{ fn *funcDef }
	emptyStmt    struct{}
)

func (varDecl) isStmt()      {}
func (exprStmt) isStmt()     {}
func (ifStmt) isStmt()       {}
func (returnStmt) isStmt()   {}
func (blockStmt) isStmt()    {}
func (forStmt) isStmt()      {}
func (whileStmt) isStmt()    {}
func (breakStmt) isStmt()    {}
func (continueStmt) isStmt() {}
func (funcDecl) isStmt()     {}
func (emptyStmt) isStmt()    {}

type parser struct {
	toks  []token
	pos   int
	depth int
}

// maxNesting bounds how deep the parser recurses, so a file of ten thousand
// "(" cannot exhaust the stack.
const maxNesting = 200

func parse(src string) ([]stmt, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	var prog []stmt
	for p.peek().kind != tEOF {
		s, err := p.statement()
		if err != nil {
			return nil, err
		}
		prog = append(prog, s)
	}
	return prog, nil
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token {
	t := p.toks[p.pos]
	if t.kind != tEOF {
		p.pos++
	}
	return t
}

func (p *parser) is(text string) bool {
	t := p.peek()
	return (t.kind == tPunct || t.kind == tKeyword) && t.text == text
}

func (p *parser) accept(text string) bool {
	if p.is(text) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expect(text string) error {
	if !p.accept(text) {
		t := p.peek()
		return fmt.Errorf("pac: line %d: expected %q, found %q", t.line, text, t.text)
	}
	return nil
}

func (p *parser) errorf(format string, a ...any) error {
	return fmt.Errorf("pac: line %d: %s", p.peek().line, fmt.Sprintf(format, a...))
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > maxNesting {
		return p.errorf("nested too deeply")
	}
	return nil
}

// optSemi accepts a semicolon or, as JavaScript's automatic semicolon
// insertion would, a closing brace or the end of the file.
func (p *parser) optSemi() { p.accept(";") }

func (p *parser) statement() (stmt, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	t := p.peek()
	switch {
	case p.accept(";"):
		return emptyStmt{}, nil
	case p.is("{"):
		return p.block()
	case t.kind == tKeyword:
		switch t.text {
		case "function":
			p.next()
			name := p.next()
			if name.kind != tIdent {
				return nil, p.errorf("function needs a name")
			}
			fn, err := p.funcRest(name.text)
			if err != nil {
				return nil, err
			}
			return funcDecl{fn: fn}, nil
		case "var", "let", "const":
			p.next()
			d, err := p.varList()
			if err != nil {
				return nil, err
			}
			p.optSemi()
			return d, nil
		case "if":
			p.next()
			if err := p.expect("("); err != nil {
				return nil, err
			}
			c, err := p.expression()
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			then, err := p.statement()
			if err != nil {
				return nil, err
			}
			var els stmt
			if p.accept("else") {
				if els, err = p.statement(); err != nil {
					return nil, err
				}
			}
			return ifStmt{cond: c, then: then, els: els}, nil
		case "return":
			p.next()
			if p.is(";") || p.is("}") || p.peek().kind == tEOF {
				p.optSemi()
				return returnStmt{}, nil
			}
			x, err := p.expression()
			if err != nil {
				return nil, err
			}
			p.optSemi()
			return returnStmt{x: x}, nil
		case "for":
			return p.forStatement()
		case "while":
			p.next()
			if err := p.expect("("); err != nil {
				return nil, err
			}
			c, err := p.expression()
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			body, err := p.statement()
			if err != nil {
				return nil, err
			}
			return whileStmt{cond: c, body: body}, nil
		case "do":
			p.next()
			body, err := p.statement()
			if err != nil {
				return nil, err
			}
			if err := p.expect("while"); err != nil {
				return nil, err
			}
			if err := p.expect("("); err != nil {
				return nil, err
			}
			c, err := p.expression()
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			p.optSemi()
			return whileStmt{cond: c, body: body, doFirst: true}, nil
		case "break":
			p.next()
			p.optSemi()
			return breakStmt{}, nil
		case "continue":
			p.next()
			p.optSemi()
			return continueStmt{}, nil
		}
	}
	x, err := p.expression()
	if err != nil {
		return nil, err
	}
	p.optSemi()
	return exprStmt{x: x}, nil
}

func (p *parser) block() (stmt, error) {
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var body []stmt
	for !p.is("}") {
		if p.peek().kind == tEOF {
			return nil, p.errorf("missing }")
		}
		s, err := p.statement()
		if err != nil {
			return nil, err
		}
		body = append(body, s)
	}
	p.next()
	return blockStmt{body: body}, nil
}

func (p *parser) varList() (varDecl, error) {
	var d varDecl
	for {
		name := p.next()
		if name.kind != tIdent {
			return d, p.errorf("expected a variable name")
		}
		var init expr
		if p.accept("=") {
			var err error
			if init, err = p.assignment(); err != nil {
				return d, err
			}
		}
		d.names = append(d.names, name.text)
		d.inits = append(d.inits, init)
		if !p.accept(",") {
			return d, nil
		}
	}
}

func (p *parser) forStatement() (stmt, error) {
	p.next()
	if err := p.expect("("); err != nil {
		return nil, err
	}
	var f forStmt
	switch {
	case p.accept(";"):
	case p.is("var") || p.is("let") || p.is("const"):
		p.next()
		d, err := p.varList()
		if err != nil {
			return nil, err
		}
		if p.is("in") || (p.peek().kind == tIdent && (p.peek().text == "in" || p.peek().text == "of")) {
			return nil, p.errorf("for-in and for-of loops are not supported in PAC files")
		}
		f.init = d
		if err := p.expect(";"); err != nil {
			return nil, err
		}
	default:
		x, err := p.expression()
		if err != nil {
			return nil, err
		}
		f.init = exprStmt{x: x}
		if err := p.expect(";"); err != nil {
			return nil, err
		}
	}
	if !p.is(";") {
		c, err := p.expression()
		if err != nil {
			return nil, err
		}
		f.cond = c
	}
	if err := p.expect(";"); err != nil {
		return nil, err
	}
	if !p.is(")") {
		x, err := p.expression()
		if err != nil {
			return nil, err
		}
		f.post = x
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	body, err := p.statement()
	if err != nil {
		return nil, err
	}
	f.body = body
	return f, nil
}

func (p *parser) funcRest(name string) (*funcDef, error) {
	if err := p.expect("("); err != nil {
		return nil, err
	}
	fn := &funcDef{name: name}
	for !p.accept(")") {
		t := p.next()
		if t.kind != tIdent {
			return nil, p.errorf("expected a parameter name")
		}
		fn.params = append(fn.params, t.text)
		if !p.is(")") {
			if err := p.expect(","); err != nil {
				return nil, err
			}
		}
	}
	b, err := p.block()
	if err != nil {
		return nil, err
	}
	fn.body = b.(blockStmt).body
	return fn, nil
}

// expression: a comma is not supported as an operator (PAC files do not
// use it outside argument lists and declarations).
func (p *parser) expression() (expr, error) { return p.assignment() }

func (p *parser) assignment() (expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	left, err := p.conditional()
	if err != nil {
		return nil, err
	}
	for _, op := range []string{"=", "+=", "-=", "*=", "/=", "%="} {
		if p.is(op) {
			switch left.(type) {
			case identExp, indexEx:
			default:
				return nil, p.errorf("cannot assign to this expression")
			}
			p.next()
			right, err := p.assignment()
			if err != nil {
				return nil, err
			}
			return assignEx{op: op, target: left, value: right}, nil
		}
	}
	return left, nil
}

func (p *parser) conditional() (expr, error) {
	c, err := p.binary(0)
	if err != nil {
		return nil, err
	}
	if !p.accept("?") {
		return c, nil
	}
	a, err := p.assignment()
	if err != nil {
		return nil, err
	}
	if err := p.expect(":"); err != nil {
		return nil, err
	}
	b, err := p.assignment()
	if err != nil {
		return nil, err
	}
	return condEx{c: c, a: a, b: b}, nil
}

// Binary operators by precedence, loosest first.
var precedence = [][]string{
	{"||"},
	{"&&"},
	{"==", "!=", "===", "!=="},
	{"<", ">", "<=", ">="},
	{"+", "-"},
	{"*", "/", "%"},
}

func (p *parser) binary(level int) (expr, error) {
	if level == len(precedence) {
		return p.unary()
	}
	left, err := p.binary(level + 1)
	if err != nil {
		return nil, err
	}
	for {
		var op string
		for _, o := range precedence[level] {
			if p.peek().kind == tPunct && p.peek().text == o {
				op = o
				break
			}
		}
		if op == "" {
			return left, nil
		}
		p.next()
		right, err := p.binary(level + 1)
		if err != nil {
			return nil, err
		}
		left = binaryEx{op: op, l: left, r: right}
	}
}

func (p *parser) unary() (expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	for _, op := range []string{"!", "-", "+", "typeof"} {
		if p.accept(op) {
			x, err := p.unary()
			if err != nil {
				return nil, err
			}
			return unaryEx{op: op, x: x}, nil
		}
	}
	if p.is("++") || p.is("--") {
		op := p.next().text
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		if _, ok := x.(identExp); !ok {
			return nil, p.errorf("%s needs a variable", op)
		}
		return updateEx{op: op, prefix: true, target: x}, nil
	}
	x, err := p.postfix()
	if err != nil {
		return nil, err
	}
	if p.is("++") || p.is("--") {
		op := p.next().text
		if _, ok := x.(identExp); !ok {
			return nil, p.errorf("%s needs a variable", op)
		}
		return updateEx{op: op, target: x}, nil
	}
	return x, nil
}

func (p *parser) postfix() (expr, error) {
	x, err := p.primary()
	if err != nil {
		return nil, err
	}
	for {
		switch {
		case p.accept("."):
			name := p.next()
			if name.kind != tIdent && name.kind != tKeyword {
				return nil, p.errorf("expected a property name")
			}
			x = memberEx{obj: x, name: name.text}
		case p.accept("["):
			idx, err := p.expression()
			if err != nil {
				return nil, err
			}
			if err := p.expect("]"); err != nil {
				return nil, err
			}
			x = indexEx{obj: x, idx: idx}
		case p.accept("("):
			args, err := p.list(")")
			if err != nil {
				return nil, err
			}
			x = callEx{callee: x, args: args}
		default:
			return x, nil
		}
	}
}

func (p *parser) list(end string) ([]expr, error) {
	var out []expr
	for !p.accept(end) {
		x, err := p.assignment()
		if err != nil {
			return nil, err
		}
		out = append(out, x)
		if !p.is(end) {
			if err := p.expect(","); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (p *parser) primary() (expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	t := p.next()
	switch t.kind {
	case tNum:
		return numLit{v: t.num}, nil
	case tStr:
		return strLit{v: t.text}, nil
	case tIdent:
		return identExp{name: t.text}, nil
	case tKeyword:
		switch t.text {
		case "true", "false":
			return boolLit{v: t.text == "true"}, nil
		case "null":
			return nullLit{}, nil
		case "undefined":
			return undefLit{}, nil
		case "function":
			name := ""
			if p.peek().kind == tIdent {
				name = p.next().text
			}
			fn, err := p.funcRest(name)
			if err != nil {
				return nil, err
			}
			return funcLit{fn: fn}, nil
		}
	case tPunct:
		switch t.text {
		case "(":
			x, err := p.expression()
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			return x, nil
		case "[":
			elems, err := p.list("]")
			if err != nil {
				return nil, err
			}
			return arrayLit{elems: elems}, nil
		case "/":
			return nil, fmt.Errorf("pac: line %d: regular expressions are not supported in PAC files here; use shExpMatch", t.line)
		}
	case tEOF:
		return nil, fmt.Errorf("pac: unexpected end of file")
	}
	return nil, fmt.Errorf("pac: line %d: unexpected %q", t.line, t.text)
}

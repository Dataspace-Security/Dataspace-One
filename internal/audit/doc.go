// Package audit holds structural tests: properties of the shape of the source
// itself, which no single package can assert about its own behaviour.
//
// It deliberately contains no production code. The tests here read the module's
// Go files and check invariants that hold across every package -- the sort of
// thing that is obvious when a human reads one file and invisible when the same
// mistake is made in forty.
//
// The bar for adding one is high: the property has to be about code structure
// rather than behaviour, and asserting it any other way has to be weaker.
// internal/server/metrics has a test of the same kind, scoped to metric names.
package audit

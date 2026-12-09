package policy

// FailClosedPossible reports whether some enabled policy in b asks to fail
// closed (Action.FailClosed with a blocking verdict) and could apply to an
// operation on channel.
//
// It answers "could a fail-closed rule have fired", not "would it": it runs
// when the decision budget expired, so nothing was evaluated. It therefore
// errs towards the channel clause alone and ignores data, subject and other
// leaves, which cannot be known at that point. A nil bundle is false -- a
// device with no policy never denies.
func FailClosedPossible(b *Bundle, channel string) bool {
	if b == nil {
		return false
	}
	for _, p := range b.Policies {
		if !p.Enabled || !p.Action.FailClosed || !p.Action.Verdict.Blocks() {
			continue
		}
		if p.Match.canReachChannel(Channel(channel)) {
			return true
		}
	}
	return false
}

// canReachChannel mirrors Condition.eval's one-field-per-node dispatch, but
// answers only whether the node could match on ch. Leaves that do not
// constrain the channel can match anywhere; a Not is treated as reachable
// because its operand cannot be evaluated without the operation.
func (c Condition) canReachChannel(ch Channel) bool {
	switch {
	case len(c.All) > 0:
		for _, sub := range c.All {
			if !sub.canReachChannel(ch) {
				return false
			}
		}
		return true
	case len(c.Any) > 0:
		for _, sub := range c.Any {
			if sub.canReachChannel(ch) {
				return true
			}
		}
		return false
	case c.Not != nil:
		return true
	case len(c.Channel) > 0:
		for _, have := range c.Channel {
			if have == ch {
				return true
			}
		}
		return false
	case len(c.Operation) > 0, c.Data != nil, c.Subject != nil,
		c.Device != nil, c.Destination != nil, c.Application != nil, c.Before != nil, c.File != nil:
		return true
	case c.Print != nil:
		// A print selector only ever matches a print job.
		return ch == Print
	case c.hasContext():
		// Time, network, location, risk, compliance and owner say nothing
		// about the channel.
		return true
	}
	// An empty condition matches nothing (see Condition.eval).
	return false
}

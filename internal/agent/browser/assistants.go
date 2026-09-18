package browser

import "strings"

// DefaultAssistantHosts are the AI assistants the extension watches out of the
// box.
//
// # Why the agent holds this list and not the extension
//
// The extension needs it to know where to attach a submit listener, so it ships
// with its own copy and works before it has ever spoken to the agent. But the
// agent's copy is authoritative and arrives in the hello response, because the
// alternative is that adding an assistant means publishing an extension update
// through Chrome's review queue. A bank that rolls out a new internal LLM on a
// Tuesday should not wait a week to see prompts to it.
//
// # What this list is not
//
// It is not policy. It decides where the extension *looks*, not what happens --
// that is a policy matching on the destination domain, the same as any other
// channel. Conflating the two would put an allowlist in the wrong layer, where
// an admin cannot see it and cannot audit a change to it.
//
// Suffix-matched, so "chatgpt.com" covers every subdomain. Consumer and
// enterprise endpoints both: the enterprise ones are the sanctioned route, and
// a policy that permits those while catching the consumer ones is exactly the
// distinction a bank wants to draw -- which it can only draw if both are seen.
var DefaultAssistantHosts = []string{
	"chatgpt.com",
	"chat.openai.com",
	"claude.ai",
	"gemini.google.com",
	"bard.google.com",
	"copilot.microsoft.com",
	"m365.cloud.microsoft",
	"perplexity.ai",
	"poe.com",
	"huggingface.co",
	"mistral.ai",
	"deepseek.com",
	"x.ai",
	"grok.com",
}

// IsAssistant reports whether a host is an AI assistant, by suffix.
//
// Suffix matching is anchored on a label boundary. A plain strings.HasSuffix
// would make "notchatgpt.com" and "evil-claude.ai" match, which turns a
// convenience list into a way for any domain to opt itself into being watched
// -- harmless here, but the same mistake in a policy matcher is not, and the
// two should not read differently.
func IsAssistant(host string, hosts []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	for _, h := range hosts {
		h = strings.ToLower(h)
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

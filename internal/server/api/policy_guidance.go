package api

import (
	"errors"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/policy"
)

// maxInsteadChars bounds the "do this instead" line. It is one line on a
// prompt, read by someone who was just stopped; a paragraph is not read.
const maxInsteadChars = 300

// validateGuidance checks what a policy tells the person it stops: the
// action.instead line and the action.approved_ai_tool link.
//
// The link is the one place a policy author puts something a browser will
// navigate to on an employee's machine, so it is held to https and to a
// rule that can reach an AI prompt -- anywhere else it is never shown, and
// storing a setting that silently does nothing is what conditionIsFeedable
// already refuses for conditions.
func validateGuidance(doc policy.PolicyDocument) error {
	instead := doc.Action.Instead
	if utf8.RuneCountInString(instead) > maxInsteadChars {
		return errors.New("action.instead: keep it to one line (300 characters at most); " +
			"it is shown on the prompt beside the reason")
	}
	if strings.ContainsAny(instead, "\r\n") {
		return errors.New("action.instead: one line, without line breaks")
	}

	tool := strings.TrimSpace(doc.Action.ApprovedAITool)
	if tool == "" {
		return nil
	}
	if len(tool) > 2048 {
		return errors.New("action.approved_ai_tool: the URL is too long")
	}
	u, err := url.Parse(tool)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("action.approved_ai_tool: give the full https address of the approved " +
			"AI tool, for example https://ai.company.com")
	}
	if !conditionCanReachChannel(doc.Match, policy.AIPrompt) {
		return errors.New("action.approved_ai_tool: only shown when the rule stops an AI prompt, " +
			"and this rule's condition never reaches the ai_prompt channel. Add ai_prompt to its " +
			"channels, or leave the approved tool empty")
	}
	return nil
}

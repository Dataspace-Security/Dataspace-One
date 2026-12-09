// Package coaching is the short "why this matters, and what to do instead"
// note a block or warn message links to, in English and Hindi.
//
// # Where the notes live, and why not on a web page
//
// A note is chosen and filled in on the device, by the agent, from text
// compiled into the agent and the tenant's overrides carried in the signed
// policy bundle; it reaches the browser in the same answer that stopped the
// upload, and the extension shows it inside its own panel. Nothing is
// fetched to read one.
//
// The alternative was a public route on the control plane (/learn/<topic>)
// that the message links to. It was not chosen, for three reasons:
//
//   - Privacy. A page the employee's browser fetches is a request the
//     server sees: an address, a time, a topic. "Who read the Aadhaar note
//     after being stopped" is exactly the record this product says it does
//     not keep. Reading a note here makes no request at all.
//   - Reach. The control plane is frequently not reachable from an
//     employee's browser (an on-premises install, a VPN that is down), and
//     a coaching link that 404s at the moment it is needed is worse than
//     none.
//   - Tenancy. A public page that honours a tenant's own wording has to
//     know the tenant from the URL, which makes the URL an identifier for
//     the customer and the page a way to enumerate them. The bundle already
//     knows the tenant and is already signed.
//
// The cost is that a change to the default wording ships with the agent,
// not instantly. A tenant's override still reaches devices on the next
// policy publish, like every other tenant setting the bundle carries.
package coaching

import (
	"strings"
	"unicode/utf8"
)

// Topic ids. Five kinds of data and three situations.
const (
	TopicIdentity    = "aadhaar-pan"
	TopicPayment     = "payment-cards"
	TopicHealth      = "health-records"
	TopicSecrets     = "source-code-secrets"
	TopicCustomer    = "customer-data"
	TopicAIAssistant = "ai-assistants"
	TopicPersonal    = "personal-email-drive"
	TopicUSB         = "usb"
)

// MaxTextChars bounds an override, per language. A note is two or three
// sentences; the panel it is shown in is 380 pixels wide.
const MaxTextChars = 600

// Text is one language's version of a note.
type Text struct {
	Title string `json:"title"`
	Body  string `json:"text"`
}

// Note is one coaching note in both languages, as the device shows it.
type Note struct {
	Topic string `json:"topic"`
	EN    Text   `json:"en"`
	HI    Text   `json:"hi"`
	// More is the note in the regional languages (i18n.go), keyed by base
	// language tag. Omitted by an agent that predates them.
	More map[string]Text `json:"i18n,omitempty"`
}

// Kind says whether a topic is about a kind of data or a situation.
type Kind string

const (
	KindData      Kind = "data"
	KindSituation Kind = "situation"
)

// Info is one catalogue entry, for the console.
type Info struct {
	Note
	Kind Kind `json:"kind"`
}

var catalogue = []Info{
	{Kind: KindData, Note: Note{
		Topic: TopicIdentity,
		EN: Text{
			Title: "Aadhaar, PAN and other ID numbers",
			Body: "Aadhaar and PAN numbers let someone open accounts or commit fraud in another person's name, " +
				"and the law (the DPDP Act and UIDAI's rules) requires us to protect them. " +
				"Share them only through approved systems, with people who need them for the task. " +
				"If you only need to refer to someone, use the last four digits or an internal customer ID.",
		},
		HI: Text{
			Title: "आधार, पैन और अन्य पहचान संख्या",
			Body: "आधार और पैन नंबर से कोई दूसरे के नाम पर खाता खोल सकता है या धोखाधड़ी कर सकता है, " +
				"और कानून (डीपीडीपी अधिनियम और UIDAI के नियम) इन्हें सुरक्षित रखना ज़रूरी बनाता है। " +
				"इन्हें केवल स्वीकृत सिस्टम से, और केवल उन्हीं लोगों से साझा करें जिन्हें काम के लिए इनकी ज़रूरत है। " +
				"अगर सिर्फ़ किसी का ज़िक्र करना हो, तो आख़िरी चार अंक या आंतरिक ग्राहक आईडी का इस्तेमाल करें।",
		},
	}},
	{Kind: KindData, Note: Note{
		Topic: TopicPayment,
		EN: Text{
			Title: "Payment cards and bank details",
			Body: "Card numbers and bank account details can be used to take money, and card rules " +
				"(PCI DSS and the RBI's) forbid storing or sending them in the clear. " +
				"Never paste them into email, chat or documents: use the payment or core-banking system, " +
				"and refer to a card by its last four digits.",
		},
		HI: Text{
			Title: "पेमेंट कार्ड और बैंक विवरण",
			Body: "कार्ड नंबर और बैंक खाते के विवरण से पैसे निकाले जा सकते हैं, और कार्ड के नियम " +
				"(PCI DSS और RBI के) इन्हें खुले रूप में रखने या भेजने से मना करते हैं। " +
				"इन्हें ईमेल, चैट या दस्तावेज़ों में कभी न चिपकाएँ: पेमेंट या कोर बैंकिंग सिस्टम का ही इस्तेमाल करें, " +
				"और कार्ड का ज़िक्र सिर्फ़ आख़िरी चार अंकों से करें।",
		},
	}},
	{Kind: KindData, Note: Note{
		Topic: TopicHealth,
		EN: Text{
			Title: "Health records",
			Body: "Diagnoses, medical record numbers and ABHA IDs are among the most sensitive things we hold " +
				"about a person, and a leak does lasting harm. " +
				"Keep them in the clinical or HR system they belong to. " +
				"If you need to discuss a case, remove names and IDs first, or ask your privacy team for the approved way.",
		},
		HI: Text{
			Title: "स्वास्थ्य रिकॉर्ड",
			Body: "बीमारी की जानकारी, मेडिकल रिकॉर्ड नंबर और ABHA आईडी किसी व्यक्ति की सबसे संवेदनशील जानकारी है, " +
				"और इसके लीक होने से लंबा नुकसान होता है। " +
				"इन्हें उसी क्लिनिकल या एचआर सिस्टम में रखें जिसके लिए ये हैं। " +
				"किसी केस पर बात करनी हो, तो पहले नाम और आईडी हटा दें, या प्राइवेसी टीम से सही तरीक़ा पूछें।",
		},
	}},
	{Kind: KindData, Note: Note{
		Topic: TopicSecrets,
		EN: Text{
			Title: "Source code and secrets",
			Body: "A password, API key or private key in the wrong place gives whoever finds it the same access you have, " +
				"and source code is the company's own work. " +
				"Keep code in the company repository and secrets in the approved vault. " +
				"If a secret has already been shared, tell your security team so it can be changed.",
		},
		HI: Text{
			Title: "सोर्स कोड और सीक्रेट्स",
			Body: "ग़लत जगह पहुँचा पासवर्ड, API की या प्राइवेट की, उसे पाने वाले को आपके जितनी ही पहुँच दे देता है, " +
				"और सोर्स कोड कंपनी का अपना काम है। " +
				"कोड को कंपनी की रिपॉज़िटरी में और सीक्रेट्स को स्वीकृत वॉल्ट में ही रखें। " +
				"अगर कोई सीक्रेट पहले ही साझा हो गया है, तो सिक्योरिटी टीम को बताएँ ताकि उसे बदला जा सके।",
		},
	}},
	{Kind: KindData, Note: Note{
		Topic: TopicCustomer,
		EN: Text{
			Title: "Customer data",
			Body: "Customers gave us their names, numbers and records for a purpose, and the DPDP Act holds us to it. " +
				"Share only what the task needs, only with people who should have it, and through company systems. " +
				"A count or a summary is often enough in place of the records themselves.",
		},
		HI: Text{
			Title: "ग्राहकों का डेटा",
			Body: "ग्राहकों ने अपने नाम, नंबर और रिकॉर्ड हमें एक ख़ास काम के लिए दिए हैं, और डीपीडीपी अधिनियम हमें उसी तक सीमित रखता है। " +
				"केवल उतना ही साझा करें जितना काम के लिए ज़रूरी हो, केवल सही लोगों से, और कंपनी के सिस्टम से। " +
				"अक्सर पूरे रिकॉर्ड की जगह गिनती या सारांश ही काफ़ी होता है।",
		},
	}},
	{Kind: KindSituation, Note: Note{
		Topic: TopicAIAssistant,
		EN: Text{
			Title: "AI assistants",
			Body: "What you type into a public AI assistant can be stored, and used to train it, outside the company's control. " +
				"Use the AI tool your organisation has approved, and describe the problem without real names, numbers or private code. " +
				"Placeholders such as [CUSTOMER] work just as well.",
		},
		HI: Text{
			Title: "एआई असिस्टेंट",
			Body: "सार्वजनिक एआई असिस्टेंट में आप जो लिखते हैं, वह कंपनी के नियंत्रण से बाहर सहेजा जा सकता है और उसे सिखाने में काम आ सकता है। " +
				"अपनी संस्था के स्वीकृत एआई टूल का इस्तेमाल करें, और समस्या को असली नाम, नंबर या निजी कोड के बिना समझाएँ। " +
				"[CUSTOMER] जैसे प्लेसहोल्डर से भी काम उतना ही अच्छा चलता है।",
		},
	}},
	{Kind: KindSituation, Note: Note{
		Topic: TopicPersonal,
		EN: Text{
			Title: "Personal email and drives",
			Body: "Once company data is in a personal mailbox or drive, the company can no longer protect it, delete it, " +
				"or know who sees it. " +
				"Keep work files in your work account and share them with the company's own tools. " +
				"If you need to work from elsewhere, ask IT about approved remote access.",
		},
		HI: Text{
			Title: "निजी ईमेल और ड्राइव",
			Body: "कंपनी का डेटा निजी मेलबॉक्स या ड्राइव में पहुँचने के बाद कंपनी न उसे सुरक्षित रख सकती है, न मिटा सकती है, " +
				"न जान सकती है कि उसे कौन देख रहा है। " +
				"काम की फ़ाइलें अपने ऑफ़िस अकाउंट में रखें और कंपनी के अपने टूल से ही साझा करें। " +
				"कहीं और से काम करना हो, तो आईटी से स्वीकृत रिमोट एक्सेस के बारे में पूछें।",
		},
	}},
	{Kind: KindSituation, Note: Note{
		Topic: TopicUSB,
		EN: Text{
			Title: "USB drives",
			Body: "USB drives are easy to lose and rarely encrypted, so whatever is on one can end up with anyone. " +
				"Share files through the company's file share or approved transfer tool instead. " +
				"If you must use a drive, use an encrypted one issued by IT.",
		},
		HI: Text{
			Title: "यूएसबी ड्राइव",
			Body: "यूएसबी ड्राइव आसानी से खो जाती हैं और उनमें अक्सर एन्क्रिप्शन नहीं होता, इसलिए उनमें रखी जानकारी किसी के भी हाथ लग सकती है। " +
				"इसकी जगह कंपनी के फ़ाइल शेयर या स्वीकृत ट्रांसफ़र टूल से फ़ाइलें भेजें। " +
				"ड्राइव इस्तेमाल करनी ही हो, तो आईटी की दी हुई एन्क्रिप्टेड ड्राइव ही लें।",
		},
	}},
}

// Catalogue returns every note with its default text, in a stable order.
func Catalogue() []Info {
	out := make([]Info, len(catalogue))
	copy(out, catalogue)
	for i := range out {
		out[i].More = regionalFor(out[i].Topic)
	}
	return out
}

// regionalFor is a fresh copy of a topic's regional texts, so a caller that
// edits a note (Resolve applies overrides) never edits the catalogue.
func regionalFor(topic string) map[string]Text {
	src := regional[topic]
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]Text, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// Known reports whether a topic id names a note.
func Known(topic string) bool {
	_, ok := lookup(topic)
	return ok
}

func lookup(topic string) (Note, bool) {
	for _, i := range catalogue {
		if i.Topic == topic {
			n := i.Note
			n.More = regionalFor(topic)
			return n, true
		}
	}
	return Note{}, false
}

// dataTopicOf maps a detector id to the kind of data it finds. Detectors not
// listed here (a tenant's own, a newer content pack's) choose no note: a
// note about the wrong thing teaches the wrong lesson.
var dataTopicOf = map[string]string{
	"aadhaar": TopicIdentity, "pan": TopicIdentity, "in_passport": TopicIdentity,
	"in_voter_id": TopicIdentity, "in_driving_licence": TopicIdentity, "us_ssn": TopicIdentity,

	"payment_card": TopicPayment, "in_bank_account": TopicPayment, "upi_vpa": TopicPayment,
	"iban": TopicPayment, "swift_bic": TopicPayment, "micr": TopicPayment, "ifsc": TopicPayment,

	"abha_number": TopicHealth, "medical_record_number": TopicHealth, "icd10_code": TopicHealth,
	"us_npi": TopicHealth, "us_dea": TopicHealth,

	"aws_access_key": TopicSecrets, "private_key": TopicSecrets, "jwt": TopicSecrets,
	"github_token": TopicSecrets, "google_api_key": TopicSecrets, "slack_token": TopicSecrets,
	"stripe_live_key": TopicSecrets, "azure_storage_key": TopicSecrets,
	"db_connection_string": TopicSecrets, "source_code": TopicSecrets,

	"email": TopicCustomer, "in_mobile": TopicCustomer, "gstin": TopicCustomer,
}

// Situation is what the device knows about where the data was going.
type Situation struct {
	Channel string // collector channel: "ai_prompt", "usb", "browser_upload" ...
	// PersonalAccount is true when the destination site's signed-in account
	// is personal (policy.AccountPersonal).
	PersonalAccount bool
}

// Topics chooses at most two notes for one decision: one about the data,
// in the order the deciding policy's detectors were found, and one about
// the situation. ownData is an exact-match hit on the tenant's own records,
// which is customer data whatever the detectors made of it.
func Topics(detectors []string, ownData bool, s Situation) []string {
	var out []string
	for _, id := range detectors {
		if t, ok := dataTopicOf[id]; ok {
			out = append(out, t)
			break
		}
	}
	if len(out) == 0 && ownData {
		out = append(out, TopicCustomer)
	}
	switch {
	case s.Channel == "ai_prompt":
		out = append(out, TopicAIAssistant)
	case s.Channel == "usb":
		out = append(out, TopicUSB)
	case s.PersonalAccount:
		out = append(out, TopicPersonal)
	}
	return out
}

// Override is a tenant's own wording for one note, per language. An empty
// language keeps the default for that language.
type Override struct {
	EN string `json:"en,omitempty"`
	HI string `json:"hi,omitempty"`
}

// Resolve turns topics into notes, the tenant's wording winning over the
// default per language. Nil when the tenant has switched coaching off, and
// unknown topics are skipped.
func Resolve(topics []string, off bool, overrides map[string]Override) []Note {
	if off || len(topics) == 0 {
		return nil
	}
	var out []Note
	for _, t := range topics {
		n, ok := lookup(t)
		if !ok {
			continue
		}
		if o, ok := overrides[t]; ok {
			if s := Clean(o.EN); s != "" {
				n.EN.Body = s
			}
			if s := Clean(o.HI); s != "" {
				n.HI.Body = s
			}
		}
		out = append(out, n)
	}
	return out
}

// Clean trims an override and collapses its whitespace, and refuses (returns
// "") one that is too long or not valid UTF-8. The API refuses those
// outright; this is the device's own check on what the bundle carried.
func Clean(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxTextChars {
		return ""
	}
	return s
}

import { create } from "zustand";

/**
 * The end-user portal's languages (PRD 40): English, Hindi, Marathi, Tamil,
 * Telugu, Bengali, Kannada and Gujarati.
 *
 * Only the self-service area is translated: the administrator console stays
 * in English. The tables below are flat key -> text maps; a missing key falls
 * back along the same chain the agent's coaching notes use
 * (internal/coaching/i18n.go): the exact tag, its base language, English. A
 * test keeps every language complete, so the fallback is a safety net, not a
 * way to ship half a table.
 *
 * Right to left: none of these languages is, but `dirOf` and the portal's
 * root `dir` attribute are wired so an RTL language (Urdu is the likely
 * first) needs only its table. Layout in the portal uses logical properties
 * (ms-/me-, text-start) rather than left/right for the same reason.
 *
 * The regional translations were written for this release and have not yet
 * been reviewed by native speakers; docs/PRD_GAP_AUDIT.md lists that.
 */

export interface PortalLanguage {
  code: string;
  /** The language's name in its own script, for the picker. */
  name: string;
}

/** Same codes, same order as the server's portalLanguages. */
export const LANGUAGES: readonly PortalLanguage[] = [
  { code: "en", name: "English" },
  { code: "hi", name: "हिन्दी" },
  { code: "mr", name: "मराठी" },
  { code: "ta", name: "தமிழ்" },
  { code: "te", name: "తెలుగు" },
  { code: "bn", name: "বাংলা" },
  { code: "kn", name: "ಕನ್ನಡ" },
  { code: "gu", name: "ગુજરાતી" },
];

const RTL = new Set(["ar", "he", "fa", "ur"]);

export function dirOf(lang: string): "rtl" | "ltr" {
  return RTL.has(baseOf(lang)) ? "rtl" : "ltr";
}

function baseOf(lang: string): string {
  return (lang || "").toLowerCase().split("-")[0] ?? "";
}

const en = {
  "portal.name": "Self-service",
  "nav.activity": "My activity",
  "nav.requests": "My requests",
  "lang.label": "Language",
  "req.heading": "Ask for something",
  "req.intro":
    "Ask your security team for access to a USB device, an exception to a data-protection rule, or software. You can follow each request below.",
  "req.fromPrompt":
    "You came here from a message on your device. We have filled in what we could.",
  "kind.legend": "What do you need?",
  "kind.usb_access": "USB access",
  "kind.dlp_exception": "An exception to a rule",
  "kind.software": "Software",
  "subject.usb_access": "Which USB device (make, model or serial number)",
  "subject.dlp_exception": "Which rule, or what you were stopped from doing",
  "subject.software": "Which program",
  "field.justification": "Why do you need it?",
  "field.justificationHint":
    "At least 10 characters. Your security team reads this.",
  "field.duration": "For how long",
  "duration.1d": "1 day",
  "duration.7d": "7 days",
  "duration.30d": "30 days",
  "duration.permanent": "Permanently",
  "action.send": "Send request",
  "action.sending": "Sending…",
  "action.withdraw": "Withdraw",
  "msg.sent": "Your request was sent. You can follow it below.",
  "msg.error": "Something went wrong. Please try again.",
  "list.heading": "My requests",
  "list.empty": "You have not asked for anything yet.",
  "list.note": "Note from your security team",
  "status.pending": "Waiting for a decision",
  "status.approved": "Approved",
  "status.denied": "Not approved",
  "status.withdrawn": "Withdrawn",
  "events.hidden":
    "Your organisation has chosen not to show your own events here. Your requests are still shown.",
} as const;

export type StringKey = keyof typeof en;
type Table = Record<StringKey, string>;

const hi: Table = {
  "portal.name": "स्व-सेवा",
  "nav.activity": "मेरी गतिविधि",
  "nav.requests": "मेरे अनुरोध",
  "lang.label": "भाषा",
  "req.heading": "कुछ माँगें",
  "req.intro":
    "अपनी सुरक्षा टीम से यूएसबी डिवाइस की अनुमति, डेटा-सुरक्षा नियम में छूट या सॉफ़्टवेयर माँगें। हर अनुरोध की स्थिति आप नीचे देख सकते हैं।",
  "req.fromPrompt":
    "आप अपने डिवाइस पर दिखे संदेश से यहाँ आए हैं। जो जानकारी हमारे पास थी, वह भर दी गई है।",
  "kind.legend": "आपको क्या चाहिए?",
  "kind.usb_access": "यूएसबी की अनुमति",
  "kind.dlp_exception": "किसी नियम में छूट",
  "kind.software": "सॉफ़्टवेयर",
  "subject.usb_access": "कौन-सा यूएसबी डिवाइस (कंपनी, मॉडल या सीरियल नंबर)",
  "subject.dlp_exception": "कौन-सा नियम, या आपको क्या करने से रोका गया",
  "subject.software": "कौन-सा प्रोग्राम",
  "field.justification": "आपको इसकी ज़रूरत क्यों है?",
  "field.justificationHint": "कम से कम 10 अक्षर। इसे आपकी सुरक्षा टीम पढ़ेगी।",
  "field.duration": "कितने समय के लिए",
  "duration.1d": "1 दिन",
  "duration.7d": "7 दिन",
  "duration.30d": "30 दिन",
  "duration.permanent": "हमेशा के लिए",
  "action.send": "अनुरोध भेजें",
  "action.sending": "भेजा जा रहा है…",
  "action.withdraw": "वापस लें",
  "msg.sent": "आपका अनुरोध भेज दिया गया है। आप इसे नीचे देख सकते हैं।",
  "msg.error": "कुछ गड़बड़ हो गई। कृपया फिर से कोशिश करें।",
  "list.heading": "मेरे अनुरोध",
  "list.empty": "आपने अभी तक कुछ नहीं माँगा है।",
  "list.note": "आपकी सुरक्षा टीम का नोट",
  "status.pending": "फ़ैसले का इंतज़ार",
  "status.approved": "स्वीकृत",
  "status.denied": "स्वीकृत नहीं",
  "status.withdrawn": "वापस लिया गया",
  "events.hidden":
    "आपके संगठन ने यहाँ आपकी अपनी घटनाएँ न दिखाने का निर्णय लिया है। आपके अनुरोध अब भी दिखते हैं।",
};

const mr: Table = {
  "portal.name": "स्व-सेवा",
  "nav.activity": "माझी क्रिया",
  "nav.requests": "माझ्या विनंत्या",
  "lang.label": "भाषा",
  "req.heading": "काहीतरी मागा",
  "req.intro":
    "तुमच्या सुरक्षा टीमकडे यूएसबी डिव्हाइसची परवानगी, डेटा-संरक्षण नियमात सूट किंवा सॉफ्टवेअर मागा. प्रत्येक विनंतीची स्थिती तुम्ही खाली पाहू शकता.",
  "req.fromPrompt":
    "तुम्ही तुमच्या डिव्हाइसवरील संदेशावरून येथे आला आहात. आमच्याकडे असलेली माहिती भरली आहे.",
  "kind.legend": "तुम्हाला काय हवे आहे?",
  "kind.usb_access": "यूएसबी परवानगी",
  "kind.dlp_exception": "नियमात सूट",
  "kind.software": "सॉफ्टवेअर",
  "subject.usb_access": "कोणते यूएसबी डिव्हाइस (कंपनी, मॉडेल किंवा सिरियल नंबर)",
  "subject.dlp_exception": "कोणता नियम, किंवा तुम्हाला काय करण्यापासून रोखले",
  "subject.software": "कोणता प्रोग्राम",
  "field.justification": "तुम्हाला याची गरज का आहे?",
  "field.justificationHint": "किमान 10 अक्षरे. हे तुमची सुरक्षा टीम वाचेल.",
  "field.duration": "किती काळासाठी",
  "duration.1d": "1 दिवस",
  "duration.7d": "7 दिवस",
  "duration.30d": "30 दिवस",
  "duration.permanent": "कायमस्वरूपी",
  "action.send": "विनंती पाठवा",
  "action.sending": "पाठवत आहे…",
  "action.withdraw": "मागे घ्या",
  "msg.sent": "तुमची विनंती पाठवली आहे. तुम्ही ती खाली पाहू शकता.",
  "msg.error": "काहीतरी चुकले. कृपया पुन्हा प्रयत्न करा.",
  "list.heading": "माझ्या विनंत्या",
  "list.empty": "तुम्ही अद्याप काहीही मागितलेले नाही.",
  "list.note": "तुमच्या सुरक्षा टीमची नोंद",
  "status.pending": "निर्णयाची प्रतीक्षा",
  "status.approved": "मंजूर",
  "status.denied": "मंजूर नाही",
  "status.withdrawn": "मागे घेतली",
  "events.hidden":
    "तुमच्या संस्थेने येथे तुमच्या स्वतःच्या घटना न दाखवण्याचे ठरवले आहे. तुमच्या विनंत्या अजूनही दिसतात.",
};

const ta: Table = {
  "portal.name": "சுய சேவை",
  "nav.activity": "என் செயல்பாடு",
  "nav.requests": "என் கோரிக்கைகள்",
  "lang.label": "மொழி",
  "req.heading": "ஏதேனும் கோருங்கள்",
  "req.intro":
    "USB சாதன அனுமதி, தரவுப் பாதுகாப்பு விதியிலிருந்து விலக்கு அல்லது மென்பொருளை உங்கள் பாதுகாப்புக் குழுவிடம் கோருங்கள். ஒவ்வொரு கோரிக்கையின் நிலையையும் கீழே பார்க்கலாம்.",
  "req.fromPrompt":
    "உங்கள் சாதனத்தில் வந்த செய்தியிலிருந்து இங்கு வந்துள்ளீர்கள். எங்களிடம் உள்ள விவரங்களை நிரப்பியுள்ளோம்.",
  "kind.legend": "உங்களுக்கு என்ன வேண்டும்?",
  "kind.usb_access": "USB அனுமதி",
  "kind.dlp_exception": "விதியிலிருந்து விலக்கு",
  "kind.software": "மென்பொருள்",
  "subject.usb_access": "எந்த USB சாதனம் (நிறுவனம், மாடல் அல்லது வரிசை எண்)",
  "subject.dlp_exception": "எந்த விதி, அல்லது நீங்கள் எதைச் செய்யத் தடுக்கப்பட்டீர்கள்",
  "subject.software": "எந்த நிரல்",
  "field.justification": "இது உங்களுக்கு ஏன் தேவை?",
  "field.justificationHint":
    "குறைந்தது 10 எழுத்துகள். இதை உங்கள் பாதுகாப்புக் குழு படிக்கும்.",
  "field.duration": "எவ்வளவு காலத்துக்கு",
  "duration.1d": "1 நாள்",
  "duration.7d": "7 நாட்கள்",
  "duration.30d": "30 நாட்கள்",
  "duration.permanent": "நிரந்தரமாக",
  "action.send": "கோரிக்கையை அனுப்பு",
  "action.sending": "அனுப்புகிறது…",
  "action.withdraw": "திரும்பப் பெறு",
  "msg.sent": "உங்கள் கோரிக்கை அனுப்பப்பட்டது. அதைக் கீழே பார்க்கலாம்.",
  "msg.error": "ஏதோ தவறு நடந்தது. மீண்டும் முயலவும்.",
  "list.heading": "என் கோரிக்கைகள்",
  "list.empty": "நீங்கள் இதுவரை எதையும் கோரவில்லை.",
  "list.note": "உங்கள் பாதுகாப்புக் குழுவின் குறிப்பு",
  "status.pending": "முடிவுக்குக் காத்திருக்கிறது",
  "status.approved": "அனுமதிக்கப்பட்டது",
  "status.denied": "அனுமதிக்கப்படவில்லை",
  "status.withdrawn": "திரும்பப் பெறப்பட்டது",
  "events.hidden":
    "உங்கள் சொந்த நிகழ்வுகளை இங்கு காட்ட வேண்டாம் என உங்கள் நிறுவனம் முடிவு செய்துள்ளது. உங்கள் கோரிக்கைகள் இன்னும் காட்டப்படுகின்றன.",
};

const te: Table = {
  "portal.name": "స్వయం సేవ",
  "nav.activity": "నా కార్యకలాపం",
  "nav.requests": "నా అభ్యర్థనలు",
  "lang.label": "భాష",
  "req.heading": "ఏదైనా అడగండి",
  "req.intro":
    "USB పరికర అనుమతి, డేటా రక్షణ నియమం నుంచి మినహాయింపు లేదా సాఫ్ట్‌వేర్‌ను మీ భద్రతా బృందాన్ని అడగండి. ప్రతి అభ్యర్థన స్థితిని కింద చూడవచ్చు.",
  "req.fromPrompt":
    "మీ పరికరంలో వచ్చిన సందేశం నుంచి మీరు ఇక్కడికి వచ్చారు. మాకు తెలిసిన వివరాలు నింపాము.",
  "kind.legend": "మీకు ఏమి కావాలి?",
  "kind.usb_access": "USB అనుమతి",
  "kind.dlp_exception": "నియమం నుంచి మినహాయింపు",
  "kind.software": "సాఫ్ట్‌వేర్",
  "subject.usb_access": "ఏ USB పరికరం (కంపెనీ, మోడల్ లేదా సీరియల్ నంబర్)",
  "subject.dlp_exception": "ఏ నియమం, లేదా మిమ్మల్ని ఏమి చేయకుండా ఆపారు",
  "subject.software": "ఏ ప్రోగ్రామ్",
  "field.justification": "ఇది మీకు ఎందుకు అవసరం?",
  "field.justificationHint": "కనీసం 10 అక్షరాలు. దీన్ని మీ భద్రతా బృందం చదువుతుంది.",
  "field.duration": "ఎంత కాలం",
  "duration.1d": "1 రోజు",
  "duration.7d": "7 రోజులు",
  "duration.30d": "30 రోజులు",
  "duration.permanent": "శాశ్వతంగా",
  "action.send": "అభ్యర్థన పంపండి",
  "action.sending": "పంపుతోంది…",
  "action.withdraw": "ఉపసంహరించు",
  "msg.sent": "మీ అభ్యర్థన పంపబడింది. దాన్ని కింద చూడవచ్చు.",
  "msg.error": "ఏదో పొరపాటు జరిగింది. దయచేసి మళ్లీ ప్రయత్నించండి.",
  "list.heading": "నా అభ్యర్థనలు",
  "list.empty": "మీరు ఇంకా ఏమీ అడగలేదు.",
  "list.note": "మీ భద్రతా బృందం నుంచి గమనిక",
  "status.pending": "నిర్ణయం కోసం వేచి ఉంది",
  "status.approved": "ఆమోదించబడింది",
  "status.denied": "ఆమోదించబడలేదు",
  "status.withdrawn": "ఉపసంహరించబడింది",
  "events.hidden":
    "మీ సొంత ఘటనలను ఇక్కడ చూపకూడదని మీ సంస్థ నిర్ణయించింది. మీ అభ్యర్థనలు ఇంకా కనిపిస్తాయి.",
};

const bn: Table = {
  "portal.name": "স্ব-পরিষেবা",
  "nav.activity": "আমার কার্যকলাপ",
  "nav.requests": "আমার অনুরোধ",
  "lang.label": "ভাষা",
  "req.heading": "কিছু চেয়ে নিন",
  "req.intro":
    "আপনার নিরাপত্তা দলের কাছে ইউএসবি ডিভাইসের অনুমতি, তথ্য-সুরক্ষা নিয়মে ছাড় বা সফটওয়্যার চেয়ে নিন। প্রতিটি অনুরোধের অবস্থা নিচে দেখতে পাবেন।",
  "req.fromPrompt":
    "আপনি আপনার ডিভাইসের একটি বার্তা থেকে এখানে এসেছেন। আমাদের কাছে যা ছিল তা পূরণ করা হয়েছে।",
  "kind.legend": "আপনার কী দরকার?",
  "kind.usb_access": "ইউএসবি অনুমতি",
  "kind.dlp_exception": "নিয়মে ছাড়",
  "kind.software": "সফটওয়্যার",
  "subject.usb_access": "কোন ইউএসবি ডিভাইস (কোম্পানি, মডেল বা সিরিয়াল নম্বর)",
  "subject.dlp_exception": "কোন নিয়ম, বা আপনাকে কী করতে বাধা দেওয়া হয়েছে",
  "subject.software": "কোন প্রোগ্রাম",
  "field.justification": "আপনার এটি কেন দরকার?",
  "field.justificationHint": "অন্তত ১০টি অক্ষর। এটি আপনার নিরাপত্তা দল পড়বে।",
  "field.duration": "কত দিনের জন্য",
  "duration.1d": "১ দিন",
  "duration.7d": "৭ দিন",
  "duration.30d": "৩০ দিন",
  "duration.permanent": "স্থায়ীভাবে",
  "action.send": "অনুরোধ পাঠান",
  "action.sending": "পাঠানো হচ্ছে…",
  "action.withdraw": "প্রত্যাহার করুন",
  "msg.sent": "আপনার অনুরোধ পাঠানো হয়েছে। নিচে এটি দেখতে পাবেন।",
  "msg.error": "কিছু ভুল হয়েছে। আবার চেষ্টা করুন।",
  "list.heading": "আমার অনুরোধ",
  "list.empty": "আপনি এখনও কিছু চাননি।",
  "list.note": "আপনার নিরাপত্তা দলের নোট",
  "status.pending": "সিদ্ধান্তের অপেক্ষায়",
  "status.approved": "অনুমোদিত",
  "status.denied": "অনুমোদিত নয়",
  "status.withdrawn": "প্রত্যাহার করা হয়েছে",
  "events.hidden":
    "আপনার প্রতিষ্ঠান এখানে আপনার নিজের ঘটনাগুলি না দেখানোর সিদ্ধান্ত নিয়েছে। আপনার অনুরোধগুলি এখনও দেখা যায়।",
};

const kn: Table = {
  "portal.name": "ಸ್ವ-ಸೇವೆ",
  "nav.activity": "ನನ್ನ ಚಟುವಟಿಕೆ",
  "nav.requests": "ನನ್ನ ವಿನಂತಿಗಳು",
  "lang.label": "ಭಾಷೆ",
  "req.heading": "ಏನಾದರೂ ಕೇಳಿ",
  "req.intro":
    "USB ಸಾಧನದ ಅನುಮತಿ, ಡೇಟಾ ರಕ್ಷಣಾ ನಿಯಮದಿಂದ ವಿನಾಯಿತಿ ಅಥವಾ ಸಾಫ್ಟ್‌ವೇರ್ ಅನ್ನು ನಿಮ್ಮ ಭದ್ರತಾ ತಂಡದಿಂದ ಕೇಳಿ. ಪ್ರತಿ ವಿನಂತಿಯ ಸ್ಥಿತಿಯನ್ನು ಕೆಳಗೆ ನೋಡಬಹುದು.",
  "req.fromPrompt":
    "ನಿಮ್ಮ ಸಾಧನದಲ್ಲಿನ ಸಂದೇಶದಿಂದ ನೀವು ಇಲ್ಲಿಗೆ ಬಂದಿದ್ದೀರಿ. ನಮ್ಮಲ್ಲಿದ್ದ ವಿವರಗಳನ್ನು ತುಂಬಿದ್ದೇವೆ.",
  "kind.legend": "ನಿಮಗೆ ಏನು ಬೇಕು?",
  "kind.usb_access": "USB ಅನುಮತಿ",
  "kind.dlp_exception": "ನಿಯಮದಿಂದ ವಿನಾಯಿತಿ",
  "kind.software": "ಸಾಫ್ಟ್‌ವೇರ್",
  "subject.usb_access": "ಯಾವ USB ಸಾಧನ (ಕಂಪನಿ, ಮಾದರಿ ಅಥವಾ ಸರಣಿ ಸಂಖ್ಯೆ)",
  "subject.dlp_exception": "ಯಾವ ನಿಯಮ, ಅಥವಾ ನಿಮ್ಮನ್ನು ಏನು ಮಾಡದಂತೆ ತಡೆಯಲಾಯಿತು",
  "subject.software": "ಯಾವ ಪ್ರೋಗ್ರಾಂ",
  "field.justification": "ನಿಮಗೆ ಇದು ಏಕೆ ಬೇಕು?",
  "field.justificationHint": "ಕನಿಷ್ಠ 10 ಅಕ್ಷರಗಳು. ಇದನ್ನು ನಿಮ್ಮ ಭದ್ರತಾ ತಂಡ ಓದುತ್ತದೆ.",
  "field.duration": "ಎಷ್ಟು ಕಾಲ",
  "duration.1d": "1 ದಿನ",
  "duration.7d": "7 ದಿನಗಳು",
  "duration.30d": "30 ದಿನಗಳು",
  "duration.permanent": "ಶಾಶ್ವತವಾಗಿ",
  "action.send": "ವಿನಂತಿ ಕಳುಹಿಸಿ",
  "action.sending": "ಕಳುಹಿಸಲಾಗುತ್ತಿದೆ…",
  "action.withdraw": "ಹಿಂಪಡೆಯಿರಿ",
  "msg.sent": "ನಿಮ್ಮ ವಿನಂತಿ ಕಳುಹಿಸಲಾಗಿದೆ. ಅದನ್ನು ಕೆಳಗೆ ನೋಡಬಹುದು.",
  "msg.error": "ಏನೋ ತಪ್ಪಾಗಿದೆ. ದಯವಿಟ್ಟು ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ.",
  "list.heading": "ನನ್ನ ವಿನಂತಿಗಳು",
  "list.empty": "ನೀವು ಇನ್ನೂ ಏನನ್ನೂ ಕೇಳಿಲ್ಲ.",
  "list.note": "ನಿಮ್ಮ ಭದ್ರತಾ ತಂಡದ ಟಿಪ್ಪಣಿ",
  "status.pending": "ನಿರ್ಧಾರಕ್ಕಾಗಿ ಕಾಯುತ್ತಿದೆ",
  "status.approved": "ಅನುಮೋದಿಸಲಾಗಿದೆ",
  "status.denied": "ಅನುಮೋದಿಸಲಾಗಿಲ್ಲ",
  "status.withdrawn": "ಹಿಂಪಡೆಯಲಾಗಿದೆ",
  "events.hidden":
    "ನಿಮ್ಮ ಸ್ವಂತ ಘಟನೆಗಳನ್ನು ಇಲ್ಲಿ ತೋರಿಸದಿರಲು ನಿಮ್ಮ ಸಂಸ್ಥೆ ನಿರ್ಧರಿಸಿದೆ. ನಿಮ್ಮ ವಿನಂತಿಗಳು ಇನ್ನೂ ಕಾಣುತ್ತವೆ.",
};

const gu: Table = {
  "portal.name": "સ્વ-સેવા",
  "nav.activity": "મારી પ્રવૃત્તિ",
  "nav.requests": "મારી વિનંતીઓ",
  "lang.label": "ભાષા",
  "req.heading": "કંઈક માગો",
  "req.intro":
    "તમારી સુરક્ષા ટીમ પાસે USB ઉપકરણની મંજૂરી, ડેટા-સુરક્ષા નિયમમાં છૂટ અથવા સૉફ્ટવેર માગો. દરેક વિનંતીની સ્થિતિ તમે નીચે જોઈ શકો છો.",
  "req.fromPrompt":
    "તમે તમારા ઉપકરણ પરના સંદેશમાંથી અહીં આવ્યા છો. અમારી પાસે જે માહિતી હતી તે ભરી દીધી છે.",
  "kind.legend": "તમને શું જોઈએ છે?",
  "kind.usb_access": "USB મંજૂરી",
  "kind.dlp_exception": "નિયમમાં છૂટ",
  "kind.software": "સૉફ્ટવેર",
  "subject.usb_access": "કયું USB ઉપકરણ (કંપની, મોડેલ અથવા સીરિયલ નંબર)",
  "subject.dlp_exception": "કયો નિયમ, અથવા તમને શું કરતાં રોકવામાં આવ્યા",
  "subject.software": "કયો પ્રોગ્રામ",
  "field.justification": "તમને આની જરૂર કેમ છે?",
  "field.justificationHint": "ઓછામાં ઓછા 10 અક્ષર. આ તમારી સુરક્ષા ટીમ વાંચશે.",
  "field.duration": "કેટલા સમય માટે",
  "duration.1d": "1 દિવસ",
  "duration.7d": "7 દિવસ",
  "duration.30d": "30 દિવસ",
  "duration.permanent": "કાયમ માટે",
  "action.send": "વિનંતી મોકલો",
  "action.sending": "મોકલી રહ્યા છીએ…",
  "action.withdraw": "પાછી ખેંચો",
  "msg.sent": "તમારી વિનંતી મોકલાઈ ગઈ છે. તમે તેને નીચે જોઈ શકો છો.",
  "msg.error": "કંઈક ખોટું થયું. કૃપા કરી ફરી પ્રયાસ કરો.",
  "list.heading": "મારી વિનંતીઓ",
  "list.empty": "તમે હજી સુધી કંઈ માગ્યું નથી.",
  "list.note": "તમારી સુરક્ષા ટીમની નોંધ",
  "status.pending": "નિર્ણયની રાહ",
  "status.approved": "મંજૂર",
  "status.denied": "મંજૂર નથી",
  "status.withdrawn": "પાછી ખેંચી",
  "events.hidden":
    "તમારી સંસ્થાએ અહીં તમારી પોતાની ઘટનાઓ ન બતાવવાનું નક્કી કર્યું છે. તમારી વિનંતીઓ હજી પણ દેખાય છે.",
};

/** Every table, by language code. Exported for the completeness test. */
export const TABLES: Readonly<Record<string, Table>> = {
  en,
  hi,
  mr,
  ta,
  te,
  bn,
  kn,
  gu,
};

/** resolveLang is the language a tag is shown in: exact, base, English. */
export function resolveLang(tag: string | undefined | null): string {
  const t = (tag || "").toLowerCase();
  if (TABLES[t]) return t;
  const base = baseOf(t);
  return TABLES[base] ? base : "en";
}

/** t is one string in lang, by the fallback chain. */
export function t(lang: string, key: StringKey): string {
  return TABLES[resolveLang(lang)]?.[key] || en[key];
}

/** The first of the browser's languages the portal has, or English. */
export function browserLang(
  nav: { languages?: readonly string[]; language?: string } | undefined,
): string {
  const wanted = [...(nav?.languages ?? []), nav?.language ?? ""];
  for (const w of wanted) {
    const r = resolveLang(w);
    if (r !== "en" || baseOf(w) === "en") return r;
  }
  return "en";
}

const STORAGE_KEY = "dss-portal-lang";

function initialLang(): string {
  try {
    const saved = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (saved) return resolveLang(saved);
  } catch {
    // Storage blocked: fall through to the browser's languages.
  }
  return browserLang(globalThis.navigator);
}

/** The portal's chosen language, shared by its header and pages. */
export const usePortalLang = create<{
  lang: string;
  setLang: (lang: string) => void;
}>((set) => ({
  lang: initialLang(),
  setLang: (lang) => {
    const r = resolveLang(lang);
    try {
      globalThis.localStorage?.setItem(STORAGE_KEY, r);
    } catch {
      // Not persisted; still applied for this visit.
    }
    set({ lang: r });
  },
}));

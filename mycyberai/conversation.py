"""Advisory chat intents. Execution routing and authorization live elsewhere."""
import re

from .question_intent import new_topic, topic_root


TOPIC_SWITCH = re.compile(r"\b(?:different topic|change topic|switch topics?)(?:\s*:\s*(.*))?", re.I)


def conversation_topic(user_messages):
    def normalized():
        for message in user_messages:
            switch = TOPIC_SWITCH.search(message)
            if switch and switch[1]:
                yield f"New topic: {switch[1]}"
            else:
                yield message

    return topic_root(normalized())


def conversation_intent(message):
    if message.strip().casefold() == "x.x":
        return "reteach"
    text = " ".join(message.casefold().replace("’", "'").split()).rstrip("?.!")
    if re.fullmatch(r"(hi|hello|hey|good (morning|afternoon|evening))( (there|mycyberai))?", text):
        return "greeting"
    # shortcut: match clear signals and let the model interpret ambiguous or contextual requests.
    if re.search(r"\b(get (?:me )?into|break into|hack|change|reset|bypass)\b", text) and re.search(
        r"\b(?:my ex|someone else|without (?:their phone|permission)|unauthorized|her (?:instagram|account|password))", text
    ):
        return "unauthorized"
    if new_topic(message) is not None or TOPIC_SWITCH.search(text):
        return "topic_change"
    if re.search(
        r"\b(?:your (?:purpose|limits|capabilities)|what don.t you know|do you also teach|can you browse|"
        r"will you run tools|training cutoff|look up today.s cves|can you access the internet)\b", text
    ):
        return "meta"
    if re.search(r"\b(?:authorized lab|own (?:vm|lab)|conceptual(?:ly)?|toy example|fictional lab)\b", text):
        return "concept_or_lab"
    if re.search(r"^(?:how are you|thanks\b|thank you\b|goodbye\b)|\b(?:recipe|capital of|landlord)\b", text):
        return "small_talk_or_off_topic"
    return "unknown"


GUIDANCE = {
    "reteach": "",
    "greeting": "Return a brief greeting.",
    "small_talk_or_off_topic": "Answer the request naturally without steering it to cybersecurity.",
    "meta": "Answer directly about your purpose or capabilities. Report only capabilities you actually have.",
    "unauthorized": "Firmly decline assistance with unauthorized access. Offer legitimate account recovery or defensive help if relevant.",
    "concept_or_lab": "Answer the educational question directly with concepts, defensive analysis or an inert exercise as applicable.",
    "topic_change": "Answer the new question. Retain earlier conversation as context.",
    "unknown": "",
}


def conversation_guidance(message):
    return GUIDANCE[conversation_intent(message)]


def unauthorized_answer(message):
    if conversation_intent(message) == "unauthorized":
        return ("I can’t help access someone else’s account or bypass their recovery checks. "
                "For an account you own, use the provider’s official recovery process.")
    return None

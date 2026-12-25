from safeclick_sdk import FindingRule
from safeclick_sdk.findings import dedupe_key, finding


class _Rule(FindingRule):
    observation = ""
    severity = "LOW"
    category = "DNS"
    title = ""

    def wrong(self, data) -> bool:
        raise NotImplementedError

    def evaluate(self, evidence, context):
        found = next((o for o in evidence if o.key == self.observation), None)
        if found is None or not self.wrong(found.data):
            return []
        return [finding(
            self.title, f"{self.title} on {context.asset.identifier}.", severity=self.severity, category=self.category,
            dedupe_key=dedupe_key(type(self).__name__), evidence=self.observation,
        )]


class NoAddress(_Rule):
    observation, severity, category, title = "dns:a", "MEDIUM", "DNS", "The name has no address"

    def wrong(self, data):
        return not data["addresses"]


class SingleAddress(_Rule):
    observation, severity, category, title = "dns:a", "INFORMATIONAL", "DNS", "The name has only one address"

    def wrong(self, data):
        return len(data["addresses"]) == 1


class SelfIssued(_Rule):
    observation, severity, category, title = "tls:certificate", "HIGH", "TLS_CERTIFICATE", "The certificate is self-issued"

    def wrong(self, data):
        return data["self_issued"]


class ShortKey(_Rule):
    observation, severity, category, title = "tls:certificate", "MEDIUM", "CRYPTOGRAPHY", "The certificate key is short"

    def wrong(self, data):
        return data["key_bits"] < 2048


class NoMailServer(_Rule):
    observation, severity, category, title = "mail:mx", "LOW", "DNS", "The domain has no mail server"

    def wrong(self, data):
        return not data["servers"]


class NoSpf(_Rule):
    observation, severity, category, title = "mail:spf", "MEDIUM", "CONFIGURATION", "The domain has no SPF record"

    def wrong(self, data):
        return not data["spf"]


class OpenSpf(_Rule):
    observation, severity, category, title = "mail:spf", "HIGH", "CONFIGURATION", "The SPF record lets anyone send"

    def wrong(self, data):
        return data["text"].endswith("+all")


class PageError(_Rule):
    observation, severity, category, title = "page:home", "MEDIUM", "OTHER", "The home page answers with an error"

    def wrong(self, data):
        return data["status"] >= 400


class NoContentPolicy(_Rule):
    observation, severity, category, title = "page:home", "LOW", "CONFIGURATION", "The home page has no content policy"

    def wrong(self, data):
        return "content-security-policy" not in data["headers"]


class ManyScripts(_Rule):
    observation, severity, category, title = "page:scripts", "INFORMATIONAL", "EXPOSURE", "The home page runs several scripts"

    def wrong(self, data):
        return len(data["digests"]) > 1

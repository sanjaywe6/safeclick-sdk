from safeclick_sdk import Check, Observation, OperationRequest, Record
from safeclick_sdk.helpers.dns import DnsValueError, parse_mx
from safeclick_sdk.helpers.mail import find_spf


class DnsCheck(Check):
    def plan(self, target, context):
        return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "A"})]

    def parse(self, request, validated_result, context):
        state = {"status": validated_result["status"], "addresses": sorted(validated_result["records"])}
        return [Observation(key="dns:a", data=state), Record("dns_state", state)]


class TlsCheck(Check):
    def plan(self, target, context):
        return [OperationRequest(kind="TLS_CERTIFICATE_FETCH", target_host=target.identifier, port=443)]

    def parse(self, request, validated_result, context):
        state = dict(validated_result)
        return [Observation(key="tls:certificate", data=state), Record("tls_state", state)]


class EmailCheck(Check):
    def plan(self, target, context):
        return [
            OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": record_type})
            for record_type in ("MX", "TXT")
        ]

    def parse(self, request, validated_result, context):
        values = list(validated_result["records"])
        if request.params["record_type"] == "MX":
            servers = []
            for value in values:
                try:
                    servers.append(parse_mx(value).exchange)
                except DnsValueError:
                    continue
            state = {"servers": sorted(servers)}
            return [Observation(key="mail:mx", data=state), Record("mail_servers", state)]
        spf = find_spf(values)
        state = {"spf": spf.record is not None, "text": next((v for v in values if v.startswith("v=spf1")), "")}
        return [Observation(key="mail:spf", data=state, confidence="medium"), Record("mail_policy", state)]


class HomePageCheck(Check):
    def plan(self, target, context):
        return [OperationRequest(kind="WEB_PAGE_REQUEST", target_host=target.identifier, port=443, path="/")]

    def parse(self, request, validated_result, context):
        page = {"status": validated_result["status"], "title": validated_result["title"], "headers": sorted(validated_result["headers"])}
        scripts = {"digests": sorted(validated_result["scripts"])}
        return [
            Observation(key="page:home", data=page),
            Observation(key="page:scripts", data=scripts),
            Record("page_state", page),
            Record("page_scripts", scripts),
        ]

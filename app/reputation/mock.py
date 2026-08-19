from app.reputation.base import (
    ReputationProvider,
    ReputationResult,
)


class MockReputationProvider(
    ReputationProvider
):

    name = "Local Test Provider"

    def check_url(
        self,
        url: str,
    ) -> ReputationResult:

        return ReputationResult(
            checked=True,
            malicious=False,
            suspicious=False,
            confidence="LOW",
            sources=[
                self.name
            ],
            detections=[],
            errors=[],
        )

    def check_domain(
        self,
        domain: str,
    ) -> ReputationResult:

        return ReputationResult(
            checked=True,
            malicious=False,
            suspicious=False,
            confidence="LOW",
            sources=[
                self.name
            ],
            detections=[],
            errors=[],
        )

# Work approval design example

Requests arrive at the intake gateway from an external requester.
The gateway sends work to a queue and the worker consumes it.
The requester can submit work only within its permitted scope.
The worker verifies the stated message producer before handling a request.
Every queued item can expire.
The expiry transition moves a queued item into the expired state.
The archive is operated by a separate service provider.

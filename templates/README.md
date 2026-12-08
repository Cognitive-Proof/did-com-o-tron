# Consent templates

Copied from consent-a-tron (`templates/`, commit 069921d), with the self-signed license template
left out: in did-com-o-tron the person giving consent always cosigns from their wallet. The JSON
schemas in `../schemas/` come from the same commit. Keep both in sync with consent-a-tron until the
consent library is extracted into a shared crate.

Templates with `credentialType` add the example actors' guild layer (governance framework
`https://guild.example/gf/likeness-consent/v1`, as consent-a-tron's `mint` tool does). Until
did-com-o-tron hosts status lists (milestone 6) their credentials carry no status entry, so the
consent can't be withdrawn.

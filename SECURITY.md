# Security

The registry tells AI-agent firewalls which contracts belong to which project. A wrong entry is
a security problem. Please report privately, through
[a private advisory](https://github.com/accuard-team/accuard-registry/security/advisories/new):

- a listed contract that is not what its listing says, or that has turned malicious;
- a way to get a contract listed without controlling the project's website;
- a way to make a firewall accept a snapshot that the registry key did not sign;
- a flaw in the checks in `src/`.

Please do not open a public issue for these. We answer within three working days.

A listing says who a contract is. It is not an audit and not a promise that the contract is
safe; see the README for what is and is not checked.

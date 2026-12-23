### Security

- **Password policy.** A password of nothing but whitespace, and one that only repeats a context-specific word such as `qiick-qiick-qiick`, are now refused.
- **Two-factor exemptions.** Boot and `access:check` refuse a bare `*` in `access.two_factor.exempt_route_names`, which turned two-factor authentication off for every named route.

### Upgrade notes

- Replace a bare `*` in `access.two_factor.exempt_route_names` with the names of the routes that must stay open, or the application does not boot.

### Security

- Security: fixes GHSA-cp83-pm58-gq9c

### Upgrade notes

- **Writes without an actor.** `ExclusiveSuperAdmin::write()` treats a missing actor as a trusted system write only while nobody acts. See [UPGRADING.md](UPGRADING.md#from-100-rc8-to-the-next-release-candidate).

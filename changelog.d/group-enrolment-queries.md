### Changed

- **Group membership writes.** `WriteResourceGroupAction::addMember()` and `removeMember()` check only the user whose membership changes, so their cost no longer grows with the size of the group. Role syncs, deletions and restores, and `ExclusiveSuperAdmin::write()` over many users, now find possible super-admins with a few set queries instead of about six queries per user. The super-admin rules are unchanged. All other role and group writes wait on the same lock, so they wait less.

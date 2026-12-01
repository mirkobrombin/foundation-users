# users

User and group lookups for Foundation programs on Linux, with the results and error texts of Go's
`os/user` built with cgo. The lookups go through the C library (`getpwnam_r`, `getpwuid_r`,
`getgrnam_r`, `getgrgid_r`, `getgrouplist`), so NSS modules are honoured.

| Name | Does |
| --- | --- |
| `Lookup`, `LookupId` | find a `User` by login name or by decimal user id |
| `LookupGroup`, `LookupGroupId` | find a `Group` by name or by decimal group id |
| `GroupIds` | list the group ids of a user, the primary group included |
| `ShadowPassword` | read the password field of a user's shadow entry, which needs the right to read `/etc/shadow` |
| `Atoi` | parse a decimal integer as `strconv.Atoi` does on a 64-bit system |

`User.Name` is the gecos field up to its first comma. Ids are decimal text, as in Go. An id is cut
to its low 32 bits before the lookup, as a C cast to `uid_t` does, so `LookupId("4294967296")`
finds root. Bytes that are not UTF-8 come back as U+FFFD.

Failures come back as text, worded as Go words them: `user: unknown user alex`,
`user: unknown userid 1234`, `group: unknown group wheel`, `strconv.Atoi: parsing "x": invalid
syntax`.

## Use

```
dependency users ^0.1.0 registry foundation
```

```foundation
import std.text
import users

fn homeOf(name String) String {
    const found = users.Lookup(name) else {
        return ""
    }
    text.Copy(found.HomeDir)
}
```

## Tests

```sh
foundationc package resolve .
foundationc test .
```

## License

MIT OR Apache-2.0.

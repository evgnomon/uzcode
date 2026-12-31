# uz iam

Accounts, roles and groups, through IAM's management API on
`https://IAM_HOST:8443`. It answers only to the mesh, so this machine has to
be in it.

```bash
uz iam roles [NAME]                      # the roles, or one with its permissions
uz iam groups [NAME]
uz iam show ada@example.com              # groups, roles, each permission and what gives it
uz iam grant ada@example.com role NAME [--until 2027-01-31]
uz iam grant ada@example.com group NAME
uz iam revoke ada@example.com role NAME  # or group NAME
uz iam logout                            # forget the token
```

Each takes `--host IAM_HOST` and `--context CONTEXT`.

- `uz iam login` wants a passkey touched in the browser, and the others do
  the same when they have no token: that is the user's part.
- The roles and groups come with the code; `grant` and `revoke` only hand
  them out. `--until` is the start of that day in UTC, or an RFC 3339 time.
- Only an owner gives or takes away the roles staff and owner and the group
  staff, and nobody gives more than they hold.
- `grant` and `revoke` change what a person may do: `ask: true`, and `show`
  the account first.

`uz iam serve`, `migrate`, `import-api` and `uz-iam iam ...` are the server's
side, on its database. The last one is how the first owner is made, or gets
back in; it stands above the rules here, so leave it to the user.
`uz-iam iam app EMAIL` says whether an account has its authenticator app, and
its `remove` and `allow-reset` let someone back in who lost the app and the
recovery codes, or the password before there was an app.

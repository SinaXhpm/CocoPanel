# Tenant identity reservations

`adios-account-id` reserves a Linux UID and ext4 project ID together for an account on one host. The reseller and account names are case-sensitive. Each account name, UID and project ID is unique across resellers within the registry. The command records reservations only. OS user creation, filesystem project assignment and quota policy publication are later provisioning steps.

Build for Linux with `CGO_ENABLED=0 go build -o adios-account-id ./cmd/adios-account-id`. Use a single persistent registry per host, owned by the account provisioning operator. Its directory has mode 0700 and belongs under an administrator-controlled parent. Back up the registry along with tenant data and restore the matching registry before allocating further IDs.

Choose dedicated ranges that are unused by existing tenants, local or directory-service users, reserved system identities, and other provisioning tools. The registry tracks allocations made through this command. The ranges below are examples. Both endpoints are inclusive.

```sh
adios-account-id init -uid-range 40000-49999 -project-range 100000-109999
adios-account-id reserve -owner seller -account alice
adios-account-id lookup -owner seller -account alice
adios-account-id preflight -owner seller -account alice
```

The default directory is `/var/lib/adios-account-id`. Use the same absolute `-state` directory with each command when overriding it.

```json
{"owner":"seller","account":"alice","uid":40000,"project":100000}
```

Concurrent calls for the same owner and account return the same reservation. A repeat after a lost response also returns the committed IDs. Changing the owner of a reserved name, reinitializing with different ranges or exhausting either range fails. Both IDs remain reserved throughout the tenant lifecycle, including suspension and retirement. Run this CLI as the trusted operator using a verified reseller and account name.

Preflight opens the existing registry read-only. It checks the reserved login name and UID and the proposed private group with the same name and numeric GID. It also checks for existing primary GID use and supplementary membership under the proposed name. The proposed private group supports names up to 32 bytes. All-numeric panel account names require a separate login mapping before provisioning.

On Debian hosts with `passwd: files` and `group: files` in `/etc/nsswitch.conf`, preflight checks both local databases and the active NSS resolver via `/usr/bin/getent`. It verifies that the resolver can find a known entry in each database. Unsupported NSS sources, malformed or unreadable account files and lookup errors leave availability unconfirmed and exit with an error. Success prints the reservation as JSON. Another process can claim a name or ID after the check. The future OS account creator must check again and handle collisions at creation time.

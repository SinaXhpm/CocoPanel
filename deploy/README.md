# Installing and updating CocoPanel

For a fresh Debian 13 (trixie) server: 2 GB of memory (1 GB for `--profile web-only`), and its own full hostname, such as `server.example.com`. The installer stops before it changes anything if something is missing, and says what.

## 1. Get the files onto the server

Clone the repository on the server, or copy it there.

The installer builds the programs, which takes about 5 minutes and 1.5 GB of free memory. For a small server, build them on another Debian 13 computer first and copy the repository with the new `bin/` folder:

```sh
bash deploy/build.sh
```

## 2. Prepare /home

Each account gets a share of the disk, which needs a file system with project quotas: ext4 or XFS. One command sets that up, if `/home` is still empty:

```sh
sudo bash deploy/home-volume.sh disk /dev/sdb    # an empty disk or partition: the better choice
sudo bash deploy/home-volume.sh image 50         # or 50 GiB of the system disk
```

It refuses a disk that is not blank. Debian's *cloud* kernels have no project quotas; the command then says which kernel to install.

If `/home` is an XFS file system of its own already, as AlmaLinux and Rocky Linux often make it, this turns its quotas on and keeps its files:

```sh
sudo bash deploy/home-volume.sh xfs
```

While somebody is logged in from `/home`, that takes a restart; the command says so. Where XFS is the system disk itself and `/home` a folder on it, the quotas need the kernel option `rootflags=prjquota` ([how](PLATFORMS.md#almalinux-10-and-rocky-linux-10)); the accounts can then fill the system disk together, so a disk of their own is the better choice.

## 3. Install

```sh
sudo bash deploy/install.sh
```

| Option | What |
|---|---|
| `--profile web-only` | Sites only: no mail, DNS, databases, FTP and containers |
| `--public-ip 203.0.113.7` | The address the Internet sees, for a server behind NAT |
| `--home-base /srv/home` | Another place for the homes (`HOME_BASE=/srv/home` for `home-volume.sh`) |
| `--admin-user name` | The first login; `admin` by default |
| `--scheduled-reboots` | Restart by itself at night when an update needs it |
| `--fast-reboots` | The same without the start of the hardware, so the server is back sooner ([how](upgrades/README.md#fast-reboots)) |

At the end it shows the addresses, the login and its password, once. The first sign-in asks for two-factor authentication.

If it stops halfway, because a download hung or the connection dropped, run the same command again: it goes on with what is there and shows a new password at the end.

## 4. First steps in the panel

1. Turn automatic certificates on. The server gets one as soon as its hostname points to it.
2. Name your name servers.
3. Containers: the plans that come with the panel allow 2 and 8. Plans of an older installation have none until you set `MaxContainers`. A server that reaches Docker Hub badly can name mirrors in `/etc/coco/agent.json`: `"RegistryMirrors": {"docker.io": ["mirror.example.com"]}`; `coco-agent -reconcile` then gives them to accounts that have containers already.
4. Turn the firewall on. It opens the ports of every service by itself:

| Port | For |
|---|---|
| 80, 443 | Sites |
| 2083, 2087 | The panel, for account owners and for admins |
| 2082, 2086 | Only lead to 2083 and 2087, as on cPanel |
| 2078, 2080, 2096 | Web Disk, calendars and contacts, webmail |
| 21 and 49152 to 65534 | FTP |
| 22 | SSH and SFTP |
| 25, 465, 587, 143, 993, 110, 995, 4190 | Mail |
| 53 | DNS |
| 2222 | DirectAdmin's API, for billing systems; browsers go on to 2083 |

5. Add the first account.

Coming from cPanel, WHM or DirectAdmin? [FAMILIAR.md](../FAMILIAR.md) lists the addresses, commands and files you know and what they are here.

## Updating

```sh
git pull
sudo bash deploy/update.sh
```

It installs the packages a newer version needs, replaces the programs and the panel's own configuration, and leaves accounts, files, mail and settings alone. At the end it writes each account's web server files as the new version has them; what stays the same is not restarted. If a step fails, the connection drops or the panel does not answer afterwards, the old version comes back by itself. The system's own updates come every night ([upgrades](upgrades/README.md)).

The programs are built on the server, unless `bin/` has those of this version already. On a small server, build them on another computer with the same distribution (`bash deploy/build.sh`), copy them over and name their folder: `sudo bash deploy/update.sh --bin-dir /root/coco-bin`. The [candidate platforms](PLATFORMS.md) update the same way.

The WordPress manager needs WP-CLI from GitHub. Where the server cannot get it, the installer says so and goes on. Download the release named in [wp-cli.sh](wordpress/wp-cli.sh) elsewhere, copy it to the server and run `sudo bash deploy/wordpress/wp-cli.sh FILE`; its checksum is compared all the same.

## Laravel Octane

Accounts can run Laravel projects with Octane once FrankenPHP is on the server. It is not installed by itself: it takes 190 MB, and it brings a PHP of its own (8.6.1 now) that Debian's updates do not reach.

```sh
sudo bash deploy/frankenphp/frankenphp.sh
```

This downloads the one release named in [frankenphp.sh](frankenphp/frankenphp.sh) from GitHub and compares its checksum. For a server that cannot reach GitHub, download the file elsewhere and give its path to the script. After that, `update.sh` keeps it at the release this version of CocoPanel was made with, and restarts the projects that use it when it changes.

## Checking an installation

On a server without customers yet, this makes an account, uses every service with it, and deletes it again:

```sh
sudo python3 lab/installed_smoke.py 'the admin password'
```

With `--online` it also installs a WordPress from wordpress.org.

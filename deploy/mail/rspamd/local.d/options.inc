# AdiosPanel: Rspamd asks the server's own Unbound resolver (port 5335, see
# /etc/unbound/unbound.conf.d/adios-rspamd.conf). Public blocklists such as
# Spamhaus refuse queries that come through shared public resolvers
# (8.8.8.8, 1.1.1.1, most hosting providers' resolvers).
dns {
  nameserver = ["127.0.0.1:5335"];
}

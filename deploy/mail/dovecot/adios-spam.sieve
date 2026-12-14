# AdiosPanel: file mail that Rspamd marked as spam into Junk.
require ["fileinto", "mailbox"];
if header :is "X-Spam" "Yes" {
  fileinto :create "INBOX.Junk";
  stop;
}

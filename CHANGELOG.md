# Changelog

## 0.4.6

- No change in what it does: the owner's names are out of its comments and notes, so it can go in the Souko disk image.

## 0.4.5

- `nfs_share` waits for TrueNAS's NFS restart to finish, so shares made one after another are all exported
  (the last of four made in a row was left out).

## 0.4.4

- `nas_address` refuses while another TrueNAS card gets its address by DHCP: applying restarts every card and a DHCP
  one may not get its lease back (2026-12-10: TrueNAS lost its main address for 7 minutes until rolled back).

## 0.4.3

- `nas_address`: TrueNAS's undo window is 4 min (it restarts every card, and a DHCP card took about a minute to
  answer again, so 60 s always ran out); Hisho keeps trying to check in during it.

## 0.4.2

- `nas_address`: applying a network change restarts TrueNAS's networking and can drop Hisho's connection; Hisho now
  checks in on a new connection inside TrueNAS's 60 s (0.4.1 still lost it and TrueNAS rolled back).

## 0.4.1

- `nas_address`: waits up to 2 min for TrueNAS to apply a network change (15 s timed out before the check-in, so
  TrueNAS rolled the address back), then confirms the address was kept.

## 0.4.0

- Changes you approve (2026-12-10, for a private NFS link between TrueNAS and a VM next to it): Sign in once also
  makes `hisho-<machine>-manage` (no password, no SMB, in Local Administrators) and its API key (`manage_key`).
  Only the new change tools use it, each limited to its own methods:
  - `nfs_share`: share one folder over NFS to the given networks only (never everyone), every file written as one
    user like its SMB share; turns NFS (v3 + v4) on; updates an existing share of the same path.
  - `nas_address`: a fixed address on one network card, applied with TrueNAS's 60 s rollback and checked in; never
    the card Hisho reaches TrueNAS through.
  - `nas_network` (read): network cards and NFS shares.
- An entry made before 0.4.0: press Sign in once again to get the admin key (it also makes a fresh read-only key).
  Remove from TrueNAS deletes both users and keys.

## 0.3.0

- Safe next to another Hisho: Sign in once names its user and API key after the machine Hisho runs on
  (`hisho-<machine>`) and only makes new things: a user, group or key name already in use gets the next free
  suffix (-2, -3...), and an existing user is no longer reused (0.2.0 reused `hisho`). The entry records what was
  made (`made`: names and ids, never the key).
- Remove from TrueNAS: on an entry made by Sign in once, the admin login once more (over the remembered
  certificate) deletes exactly its API key(s) and the user it made (with that user's own group); already-gone
  items are said, not an error. Then Hisho forgets the entry.

## 0.2.0

- Found on your network: the page lists the TrueNAS it sees (their sign-in page), with Use this.
- Sign in once: type an admin login once and Hisho makes its own user hisho (no password, no SMB, Read-only
  Administrators group) and an API key for it, over the pinned websocket API; the password is not kept. An existing
  user is reused and a key name in use gets a dated name. Without a read-only group (or if that key can't read) the
  key is the admin's, and the page says so. Two-factor admins are told to make the key by hand.
- Setup help says to use Sign in once, and that a key can do whatever its user can.

## 0.1.2

- Every field on its setup form says in plain words what it is, and links to where to get it (addon.yaml `help:`, shown by Hisho's dashboard).

## 0.1.1

- README says what you need (addon.yaml you_need) and how to use it; the README check requires both.

## 0.1.0

- Moved out of Hisho into its own repository (hisho-addon-truenas); installed from the add-on store.
- Per-disk temperature alerts.

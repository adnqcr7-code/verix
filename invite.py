"""Print the invite link for your bot. Usage: python invite.py <APPLICATION_ID>
Find the ID at discord.com/developers/applications -> your app -> General Information."""
import sys

# View Channel, Send Messages, Read Message History (least privilege:
# no Embed Links/Admin/Ban/Kick/Delete — VERIX never punishes)
PERMISSIONS = 1024 + 2048 + 65536
if len(sys.argv) != 2 or not sys.argv[1].isdigit():
    raise SystemExit(__doc__)
print(f"https://discord.com/oauth2/authorize?client_id={sys.argv[1]}"
      f"&permissions={PERMISSIONS}&scope=bot%20applications.commands")

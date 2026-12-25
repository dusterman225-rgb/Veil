# Veil (new, simple version)

A small private chat for you and the people you invite. Text and photos/files. Messages are locked on each phone before they are sent.

## What is in this folder
- `index.html`, `app.js`, `style.css`, `veil-crypto.js`: the app (the encryption is only in `veil-crypto.js`)
- `firebase-config.js`: the only file you edit (six values)
- `firestore.rules`: the database rules (paste into Firebase)
- `_headers`: browser security settings (Cloudflare Pages reads this)
- `manifest.webmanifest`, `icon.svg`: lets you "Add to Home screen"

There is no custom server, no Worker, no admin page and no secrets. Firebase does sign-in and storage.

## Setup (about 20 minutes, all in a browser)
1. Firebase console > **Add project**. Name it something like `veil-chat`. This must be a NEW project, not VyroSolutions, VyqilPay or vyqil-personal. Turn Google Analytics off.
2. **Build > Authentication > Get started > Email/Password > Enable** (leave "Email link" off).
3. **Build > Firestore Database > Create database** > production mode > pick a region.
4. Firestore > **Rules** tab > delete everything > paste the contents of `firestore.rules` > **Publish**.
5. **Project settings (gear) > Your apps > Web (</>)** > register an app > copy the six values into `firebase-config.js`.
6. Upload this whole folder to its own place on your site (for example a new Cloudflare Pages project, or a folder). Do NOT overwrite the old Veil until you are happy with this one.
7. Firebase > Authentication > Settings > **Authorized domains**: add the address you uploaded to.

## Making the first (admin) account
Nobody can create an account without an invite, so the very first one needs a one-time switch:
1. Firestore Database > **Start collection**: Collection ID `settings`, Document ID `open`, add one field `open` (boolean) = `true` > Save.
2. Open the app, tap **Create an account**. Pick your name, **any 4 digits you will remember** in the code box, and your passphrase. Use this same 4-digit code every time you sign in.
3. Firebase > Authentication > Users: copy your **User UID**.
4. Firestore > **Start collection** `admins` > Document ID = your UID > add a field `ok` (boolean) = `true` > Save.
5. **Delete the `settings/open` document** so the switch is off again. (Skip this and anyone could make an account.)
6. Sign out and back in. You now see an **Invite** button.

## Inviting someone
1. Tap **Invite**, type the name you want them to have, tap **Make invite code**.
2. You see a 4-digit code once. Send it to them separately from the app address (for example by voice or a different app).
3. They tap **Create an account**, use that exact name, type the code, and make their own passphrase. The code works once and expires in 48 hours.
4. Each person signs in with **name + passphrase + the same 4-digit code**. The app shows you the code only once and does not keep it, so write it down somewhere safe if you want to be able to tell them again. If a person loses their code, they cannot get into their old account and need a new name and a new invite.

## Using it
- Names are lowercase letters, numbers and `_`.
- **New chat:** type the exact names of the people (comma separated). Add a group name if you want. The people in a chat are fixed when you create it.
- **Safety:** open it inside a chat and compare the codes with each person in person or on a call.
- **Files:** up to 5 MB each. Photos are shrunk automatically to a sharp size (about 1.5 MB). Big files are split into locked pieces and only downloaded when someone taps them.
- **Read / unread:** chats with new messages are highlighted, and the top shows how many are new. Under your latest message you see "Sent" or "Seen" (in a group, "Seen by 2 of 3"). Everyone in a chat can see when others have read it. This cannot be switched off yet.
- **Help:** the Help link opens vyqil.com.

## Video calls (one to one)
Open a chat with exactly one other person and tap **Video call**. The other person sees "is calling" with Accept and Decline, as long as they have Veil open. There are no phone notifications yet, so tell them first or message them.

**Without any setup** calls try a direct connection between the two phones. That works on many Wi-Fi networks and some mobile networks, but can fail on strict networks.

**To make calls reliable on any network** add the free-to-start relay helper:
1. Cloudflare dashboard > **Realtime > TURN Server** > create a key. Copy the **Key ID** (the long secret value is shown only once).
2. Deploy the `veil-turn` folder as a new Worker the same way you deploy your other workers. In `wrangler.jsonc` fill in `FIREBASE_PROJECT_ID` (your Veil Firebase project), `ALLOWED_ORIGIN` (the address where Veil lives) and `TURN_KEY_ID`.
3. In the Cloudflare dashboard open the `veil-turn` Worker > **Settings > Variables and Secrets** > add a **Secret** named `TURN_KEY_API_TOKEN` and paste the key's secret value. Do not paste it into chat or into any file.
4. Open `firebase-config.js` and add one line before the closing `};` (add a comma to the line above it): `turnUrl: 'https://veil-turn.YOURNAME.workers.dev'`
5. Republish `firestore.rules` (calls need two new rules).
Cloudflare's relay costs $0.05 per GB after the first 1,000 GB each month. Calls that connect directly cost nothing.

**What is protected and what is not**
- Video and sound travel straight between the two phones, encrypted by the browser. A relay, if used, only passes scrambled data along.
- The call "set-up" messages are locked with the chat's key, so only the two people in the chat can start or answer a call.
- The other person's phone can see your internet address during a direct call. (That is how direct calls work.)
- The database keeps a small record that a call happened (who, when), not what was said or shown.
- Not built: group calls, voice-only calls, ringing while the app is closed, screen sharing.

## Honest limits
- **Storage and data use:** every file lives in your Firebase database. The free plan has about 1 GB of storage and a daily read limit, so a group sharing lots of 5 MB files can hit it. Deleting a message also deletes its file.
- **Forget your passphrase or your 4-digit code = messages gone.** There is no reset. This is the price of the server not being able to read anything. The code is part of your lock, so it counts too.
- **4 digits is a speed bump, not a vault.** There are only 10,000 possible codes. It stops casual strangers, expires in 48 hours and works once, but a determined attacker who also knows the exact invited name could keep guessing. Your long passphrase is what really protects your messages. Also compare safety codes.
- **Name squatting:** someone could start (but not finish) an account under a name you invited, which blocks that name. If an invited person gets "name taken", open Firebase > Authentication > Users, delete the stray account for that name, and invite again.
- **The server can see who talks to whom, when, and how big messages are.** It cannot read the words, photos, files or group names.
- **Safety codes matter.** Without comparing them, a tampered server could in theory hand you the wrong key for someone.
- **Everyone in a chat can read all of it,** including old messages. Removing someone means starting a new chat.
- **No notifications, no message search, no forward secrecy** (if a phone and passphrase are both stolen, that person's old messages can be read). If you tick "Keep me signed in", a stolen unlocked phone can open the app.
- **Spam:** only invited people have accounts, but any of them can start a chat with you if they know your exact name.
- It has had automated tests with pretend users and has NOT had an independent security review.

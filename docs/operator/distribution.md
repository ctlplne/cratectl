# Distributing releases

1. Sign the bundle document with your own key, outside cratectl:
   `GET /api/v1/releases/app/1.0/bundle-document`, sign it as a DSSE envelope
   with payload type `application/vnd.cratectl.release-bundle.v1+json`, and
   `PUT /api/v1/releases/app/1.0/bundle-signature`. The document of a
   release's maximum 1000 files fits the 4 MiB document limit; the envelope,
   which carries the document in base64, may be up to 6 MiB.
2. Open distributions in waves:
   `POST /api/v1/releases/app/1.0/distributions {"destination": "site-a", "wave": 1}`.
   Wave 2 opens only after every wave-1 destination has acknowledged.
3. Download the bundle, resuming if interrupted:
   `curl --continue-at - --output app-1.0.tar '.../bundle?destination=site-a'`.
   Operators limit each download with `cratectld serve --bundle-bytes-per-second`.
4. At the destination, carry the bundle across any air gap and import it:
   `cratectl dist-import --bundle app-1.0.tar --trusted-key signer.pub --config site.json --destination site-a --map builds=apps --receipt receipt.json`.
   Nothing is published unless the signature and every file verify.
   A release with a VCS tag has a v2 bundle, which carries every object the
   tag reaches (ADR 0186). Map its repository to a hosted VCS repository: the
   import checks each object against its signed listing and git name, then
   pushes the tag through that repository's receive-pack. Importing again is
   harmless, but a tag the destination already holds at another object is
   refused. One tag's objects must fit one push (256 MiB).
5. Return the receipt:
   `POST /api/v1/releases/app/1.0/distributions/site-a/acknowledgment` with
   `receipt.json`.
6. `POST .../distributions/site-b/withdraw {"reason": "..."}` stops serving
   that destination's bundle. Withdrawal does not reach copies already
   downloaded; destinations must act on the notice.

In the console, **Find a release** on the **Releases** page shows the
release's distributions: each destination's wave, state and last change,
and the bundle download command for pending ones. Writers and
administrators open a distribution, record an acknowledgment by choosing
the destination's receipt file, and withdraw a distribution with a reason
there. Signing the bundle document and downloading the bundle happen
outside the console.

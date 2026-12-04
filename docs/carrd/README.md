# Updating the Cipher Rose block on thethingisbroken.com

`intro.html` is a replacement for **one paragraph** of the existing Cipher Rose shop section. It is not an entire Carrd embed. The open-source repository does not control Carrd’s publish button.

1. Wait for the tool and documentation PRs to land on `main`. Check that `docs/post-quantum-summary.png` and `docs/post-quantum-summary-mobile.png` are visible on the public repository and that the published source generates the pictured report.
2. In the Carrd editor, open the embed containing `<section id="ttib-cipher-rose-shop"`. Save a copy of that embed locally. Leave its logo heading and its styles as they are.
3. Within that section only, find **one** copy of the introductory paragraph below. Replace only that paragraph with the contents of `intro.html`. If the text has changed or appears more than once, inspect the current section instead of replacing the embed.

   ```html
   <p>Find cryptography in selected code or review a public HTTPS page you’re authorized to check. Your code stays on your computer.</p>
   ```

4. The next paragraph, beginning `<p><strong>Free source edition.</strong>`, and every subsequent byte of the embed should be unchanged. This preserves the editions, prices, Windows availability, links and offers. Do not replace the phone/merch navigation ahead of the section or the unrelated content below it.
5. In Carrd preview at narrow and wide widths, check the links, expand the sample, and confirm the image loads with no horizontal scrolling. Compare the original and revised commerce text and destinations before publishing. Merging a docs PR does not publish the site.

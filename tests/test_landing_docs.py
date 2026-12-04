"""The Carrd fragment is informational only; the existing shop retains its offers."""
from html.parser import HTMLParser
import json
from pathlib import Path
import unittest
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
PICTURE = 'docs/post-quantum-summary.png'


class Fragment(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.nodes = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.nodes.append((tag, dict(attrs)))


class PublicCopy(unittest.TestCase):
    def test_fragment_has_sources_but_no_store_controls(self):
        html = (ROOT / 'docs/carrd/intro.html').read_text(encoding='utf-8')
        nodes = Fragment(html).nodes
        self.assertLessEqual({tag for tag, _ in nodes}, {
            'h3', 'p', 'a', 'strong', 'ul', 'li', 'details', 'summary', 'figure', 'picture', 'source', 'img', 'figcaption',
        })
        refs = [urlsplit(attrs['href']) for tag, attrs in nodes if tag == 'a']
        self.assertTrue(all(ref.scheme == 'https' for ref in refs))
        self.assertEqual({ref.hostname for ref in refs}, {'csrc.nist.gov', 'www.cisa.gov', 'www.anthropic.com'})
        self.assertNotIn('$', html)  # All prices stay in the surrounding, independently maintained shop.
        kb = json.loads((ROOT / 'knowledge/standards-v2.json').read_text(encoding='utf-8'))
        for label in kb['pqc_classification']:
            self.assertIn(f'<strong>{label}:</strong>', html)

    def test_both_surfaces_use_the_bundled_sample_image(self):
        readme = (ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertRegex(readme, r'!\[[^\]]+\]\(docs/post-quantum-summary\.png\)')
        nodes = Fragment((ROOT / 'docs/carrd/intro.html').read_text(encoding='utf-8')).nodes
        (img,) = [attrs for tag, attrs in nodes if tag == 'img']
        self.assertTrue(img.get('alt', '').strip())
        self.assertEqual(img['src'], f'https://raw.githubusercontent.com/SSHadeWizard/cipher-rose/main/{PICTURE}')
        self.assertEqual((ROOT / PICTURE).read_bytes()[:8], b'\x89PNG\r\n\x1a\n')
        (mobile,) = [attrs for tag, attrs in nodes if tag == 'source']
        mobile_path = 'docs/post-quantum-summary-mobile.png'
        self.assertEqual(mobile['media'], '(max-width: 540px)')
        self.assertEqual(mobile['srcset'], f'https://raw.githubusercontent.com/SSHadeWizard/cipher-rose/main/{mobile_path}')
        self.assertIn(f']({mobile_path})', readme)
        self.assertEqual((ROOT / mobile_path).read_bytes()[:8], b'\x89PNG\r\n\x1a\n')

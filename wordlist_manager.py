# src/wordlist_manager.py
import os
import urllib.request
import zipfile

class WordlistManager:
    def __init__(self):
        self.wordlists_dir = "wordlists"
        os.makedirs(self.wordlists_dir, exist_ok=True)
        
        # Common wordlist URLs (for auto-download)
        self.wordlist_sources = {
            'common_dirs': {
                'url': 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt',
                'filename': 'common_dirs.txt'
            },
            'big_dirs': {
                'url': 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/big.txt',
                'filename': 'big_dirs.txt'
            },
            'subdomains': {
                'url': 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt',
                'filename': 'subdomains.txt'
            }
        }
        
        self.wordlists = {}
        self.load_wordlists()
    
    def load_wordlists(self):
        """Load all available wordlists"""
        for filename in os.listdir(self.wordlists_dir):
            if filename.endswith('.txt'):
                filepath = os.path.join(self.wordlists_dir, filename)
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        words = [line.strip() for line in f if line.strip()]
                    self.wordlists[filename] = words
                    print(f"[Wordlists] Loaded {len(words)} words from {filename}")
                except Exception as e:
                    print(f"[-] Failed to load {filename}: {e}")
    
    def download_wordlists(self):
        """Download common wordlists"""
        print("[Wordlists] Downloading common wordlists...")
        
        for name, source in self.wordlist_sources.items():
            url = source['url']
            filename = source['filename']
            filepath = os.path.join(self.wordlists_dir, filename)
            
            if os.path.exists(filepath):
                print(f"  {filename} already exists, skipping...")
                continue
            
            try:
                print(f"  Downloading {filename}...")
                urllib.request.urlretrieve(url, filepath)
                print(f"  ✓ Downloaded {filename}")
            except Exception as e:
                print(f"  ✗ Failed to download {filename}: {e}")
        
        # Reload wordlists after download
        self.load_wordlists()
    
    def get_wordlist(self, name):
        """Get a specific wordlist"""
        if name in self.wordlists:
            return self.wordlists[name]
        
        # Try to find by filename
        for filename, words in self.wordlists.items():
            if name in filename:
                return words
        
        return []
    
    def generate_custom_wordlist(self, target_url, technologies=None):
        """Generate a target-specific wordlist"""
        custom_words = set()
        
        # Add technology-specific words
        if technologies:
            tech_words = self.get_technology_words(technologies)
            custom_words.update(tech_words)
        
        # Add target-specific words from URL
        domain_words = self.extract_domain_words(target_url)
        custom_words.update(domain_words)
        
        # Add common admin paths
        custom_words.update(self.get_common_admin_paths())
        
        # Add common API endpoints
        custom_words.update(self.get_common_api_endpoints())
        
        return sorted(list(custom_words))
    
    def extract_domain_words(self, url):
        """Extract words from domain name"""
        words = set()
        
        # Remove protocol and www
        domain = url.replace('http://', '').replace('https://', '').replace('www.', '')
        
        # Split by dots and dashes
        parts = domain.replace('.', '-').split('-')
        
        for part in parts:
            if part and len(part) > 2:  # Only meaningful words
                words.add(part)
                words.add(part + 'admin')
                words.add(part + 'api')
                words.add('admin' + part)
        
        return words
    
    def get_technology_words(self, technologies):
        """Get technology-specific words"""
        words = set()
        
        tech_keywords = {
            'wordpress': ['wp-admin', 'wp-content', 'wp-includes', 'wp-login.php'],
            'joomla': ['administrator', 'components', 'modules', 'templates'],
            'drupal': ['user', 'admin', 'node', 'taxonomy'],
            'php': ['phpmyadmin', 'config.php', 'admin.php', 'login.php'],
            'asp.net': ['web.config', 'aspx', 'asmx', 'webresource.axd'],
            'java': ['jsp', 'servlet', 'struts', 'web-inf'],
            'nodejs': ['node_modules', 'package.json', 'app.js', 'api']
        }
        
        for tech in technologies:
            if tech.lower() in tech_keywords:
                words.update(tech_keywords[tech.lower()])
        
        return words
    
    def get_common_admin_paths(self):
        """Get common admin paths"""
        return [
            'admin', 'administrator', 'login', 'dashboard', 'panel',
            'wp-admin', 'phpmyadmin', 'cpanel', 'webmail',
            'manager', 'management', 'admincp', 'administrator.php'
        ]
    
    def get_common_api_endpoints(self):
        """Get common API endpoints"""
        return [
            'api', 'api/v1', 'api/v2', 'graphql', 'rest', 'jsonrpc',
            'users', 'auth', 'login', 'register', 'profile', 'config'
        ]
    
    def save_custom_wordlist(self, words, filename):
        """Save custom wordlist to file"""
        filepath = os.path.join(self.wordlists_dir, filename)
        
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                for word in words:
                    f.write(word + '\n')
            
            print(f"[Wordlists] Saved custom wordlist: {filename} ({len(words)} words)")
            return filepath
            
        except Exception as e:
            print(f"[-] Failed to save wordlist: {e}")
            return None
    
    def get_stats(self):
        """Get wordlist statistics"""
        stats = {}
        
        for name, words in self.wordlists.items():
            stats[name] = len(words)
        
        return stats

if __name__ == "__main__":
    manager = WordlistManager()
    
    # Download wordlists if not present
    if not manager.wordlists:
        manager.download_wordlists()
    
    print("Wordlist stats:", manager.get_stats())
    
    # Generate custom wordlist
    custom_words = manager.generate_custom_wordlist("http://example-wordpress.com", ["wordpress"])
    print(f"Generated {len(custom_words)} custom words")
from mitmproxy import http

class traffficinterceptor:
    def __init__(self):
        self.evil = "https://evilweb.com"
        self.mutation_index = 0  # Bookmark counter to track which mutation to use next
        
    def originmutator(self, target):
        domain = self.evil.replace("https://", "").replace("http://", "")
        mutations = [
            # 1. Baseline standard fallback
            "null",
            f"http://{target}",
            
            # 2. Missing End Anchor ($) - Subdomain prepend / Suffix injection
            f"https://{target}.{domain}",
            
            # 3. Dot Omission / Concatenation
            f"https://{target}{domain}",
            
            # 4. Unescaped Dot (.) simulation - Prefix injection
            f"https://evil-{target}",
            
            # 5. Missing Start Anchor (^) - Path-based injection
            f"https://{domain}/{target}",
            
            # 6. Unicode / Parser Differential
            f"https://{target}%E2%80%8B.{domain}"
        ]
        return mutations
          
    def request(self, flow):
        current_target = flow.request.pretty_host
        mutations = self.originmutator(current_target)
        
        # Pick ONE mutation using the index and modulo, then increment the bookmark
        crafted_origin = mutations[self.mutation_index % len(mutations)]
        self.mutation_index += 1
        
        # Apply the single string to the header
        flow.request.headers["Origin"] = crafted_origin
        
        # Bridge the variable to the response hook safely using metadata
        flow.metadata["crafted_origin"] = crafted_origin

    def response(self, flow):
        # Pull the exact crafted origin used for this specific request
        crafted_origin = flow.metadata.get("crafted_origin")
        if not crafted_origin:
            return

        if flow.response.headers.get("Access-Control-Allow-Origin") == crafted_origin and flow.response.headers.get("Access-Control-Allow-Credentials") == "true":
            with open("test.txt", 'a') as f:
                # Fixed: Combined the string using an f-string instead of comma arguments
                f.write(f"{flow.request.pretty_url} > {crafted_origin} vulnerable\n")

addons = [traffficinterceptor()]

import os 
import subprocess
from mitmproxy import http


class Traffic:
    def __init__(self):
       
        self.test_origin = "https://evil-attacker-domain.com"

    def request(self, flow):
        print(flow.request.pretty_url)
       
        flow.request.headers["origin"] = self.test_origin

    def response(self, flow):
       
        allow_origin = flow.response.headers.get("Access-Control-Allow-Origin", "")
        allow_credentials = flow.response.headers.get("Access-Control-Allow-Credentials", "")

        
        reflected_origin = (allow_origin == self.test_origin)
        
        
        wildcard_with_creds = (allow_origin == "*" and allow_credentials.lower() == "true")

      
        if reflected_origin or wildcard_with_creds:
           
            print("POTENTIAL CORS VULNERABILITY DETECTED ")
           

addons = [Traffic()]
if __name__=="__main__":
    
    subprocess.run(["mitmdump","-q","-s",__file__])
    

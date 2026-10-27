from mitmproxy import http
class traffficinterceptor:
    def __init__(self):
        self.target="https://evilweb.com"
    def request(self,flow):
        flow.request.headers["Origin"]=self.target
        with open("test.txt",'a') as f:
                        f.write(str(flow.request.pretty_host)+"\n")
    def response(self,flow):
        if flow.response.headers.get("Access-Control-Allow-Origin")==self.target and flow.response.headers.get("Access-Control-Allow-Credentials")=="true":
            with open("test.txt",'a') as f:
                f.write(str(flow.request.pretty_host)+"vulnearble"+"\n")

addons=[traffficinterceptor()]
#test commit
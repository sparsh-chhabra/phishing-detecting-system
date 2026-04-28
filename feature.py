import ipaddress
import re
import urllib.request
from bs4 import BeautifulSoup
import socket
import requests
from googlesearch import search
import whois
from datetime import date
from dateutil.parser import parse as date_parse
from urllib.parse import urlparse


class FeatureExtraction:
    def __init__(self, url):
        self.features = []
        self.url = url
        self.domain = ""
        self.whois_response = None
        self.urlparse = None
        self.response = None
        self.soup = None

        try:
            self.response = requests.get(url, timeout=5)
            self.soup = BeautifulSoup(self.response.text, "html.parser")
        except:
            pass

        try:
            self.urlparse = urlparse(url)
            self.domain = self.urlparse.netloc
        except:
            pass

        try:
            self.whois_response = whois.whois(self.domain)
        except:
            pass

        self.features.append(self.UsingIp())
        self.features.append(self.longUrl())
        self.features.append(self.shortUrl())
        self.features.append(self.symbol())
        self.features.append(self.redirecting())
        self.features.append(self.prefixSuffix())
        self.features.append(self.SubDomains())
        self.features.append(self.Hppts())
        self.features.append(self.DomainRegLen())
        self.features.append(self.Favicon())
        self.features.append(self.NonStdPort())
        self.features.append(self.HTTPSDomainURL())
        self.features.append(self.RequestURL())
        self.features.append(self.AnchorURL())
        self.features.append(self.LinksInScriptTags())
        self.features.append(self.ServerFormHandler())
        self.features.append(self.InfoEmail())
        self.features.append(self.AbnormalURL())
        self.features.append(self.WebsiteForwarding())
        self.features.append(self.StatusBarCust())
        self.features.append(self.DisableRightClick())
        self.features.append(self.UsingPopupWindow())
        self.features.append(self.IframeRedirection())
        self.features.append(self.AgeofDomain())
        self.features.append(self.DNSRecording())
        self.features.append(self.WebsiteTraffic())
        self.features.append(self.PageRank())
        self.features.append(self.GoogleIndex())
        self.features.append(self.LinksPointingToPage())
        self.features.append(self.StatsReport())

    def UsingIp(self):
        try:
            ipaddress.ip_address(self.url)
            return -1
        except:
            return 1

    def longUrl(self):
        if len(self.url) < 54:
            return 1
        if len(self.url) <= 75:
            return 0
        return -1

    def shortUrl(self):
        match = re.search(r"bit\.ly|goo\.gl|tinyurl|t\.co|ow\.ly|is\.gd", self.url)
        return -1 if match else 1

    def symbol(self):
        return -1 if "@" in self.url else 1

    def redirecting(self):
        return -1 if self.url.rfind("//") > 6 else 1

    def prefixSuffix(self):
        return -1 if "-" in self.domain else 1

    def SubDomains(self):
        dots = self.url.count(".")
        if dots == 1:
            return 1
        if dots == 2:
            return 0
        return -1

    def Hppts(self):
        try:
            return 1 if self.urlparse.scheme == "https" else -1
        except:
            return 1

    def DomainRegLen(self):
        try:
            exp = self.whois_response.expiration_date
            cre = self.whois_response.creation_date
            if isinstance(exp, list):
                exp = exp[0]
            if isinstance(cre, list):
                cre = cre[0]
            age = (exp.year - cre.year) * 12 + (exp.month - cre.month)
            return 1 if age >= 12 else -1
        except:
            return -1

    def Favicon(self):
        try:
            if not self.soup:
                return -1
            for link in self.soup.find_all("link", href=True):
                href = link["href"]
                if self.domain in href:
                    return 1
            return -1
        except:
            return -1

    def NonStdPort(self):
        return -1 if ":" in self.domain else 1

    def HTTPSDomainURL(self):
        return -1 if "https" in self.domain else 1

    def RequestURL(self):
        try:
            if not self.soup:
                return -1
            total = 0
            success = 0
            for tag in self.soup.find_all(src=True):
                total += 1
                if self.domain in tag["src"]:
                    success += 1
            if total == 0:
                return 0
            perc = success / total * 100
            if perc < 22:
                return 1
            if perc < 61:
                return 0
            return -1
        except:
            return -1

    def AnchorURL(self):
        try:
            if not self.soup:
                return -1
            total = 0
            unsafe = 0
            for a in self.soup.find_all("a", href=True):
                total += 1
                href = a["href"].lower()
                if "#" in href or "javascript" in href or "mailto" in href or self.domain not in href:
                    unsafe += 1
            if total == 0:
                return -1
            perc = unsafe / total * 100
            if perc < 31:
                return 1
            if perc < 67:
                return 0
            return -1
        except:
            return -1

    def LinksInScriptTags(self):
        try:
            if not self.soup:
                return -1
            total = 0
            success = 0
            for tag in self.soup.find_all(["link", "script"]):
                src = tag.get("href") or tag.get("src")
                if src:
                    total += 1
                    if self.domain in src:
                        success += 1
            if total == 0:
                return 0
            perc = success / total * 100
            if perc < 17:
                return 1
            if perc < 81:
                return 0
            return -1
        except:
            return -1

    def ServerFormHandler(self):
        try:
            if not self.soup:
                return -1
            forms = self.soup.find_all("form", action=True)
            if not forms:
                return 1
            for f in forms:
                action = f["action"]
                if action == "" or action == "about:blank":
                    return -1
                if self.domain not in action:
                    return 0
            return 1
        except:
            return -1

    def InfoEmail(self):
        try:
            return -1 if re.search(r"mailto:", self.response.text) else 1
        except:
            return -1

    def AbnormalURL(self):
        return -1

    def WebsiteForwarding(self):
        try:
            redirects = len(self.response.history)
            if redirects <= 1:
                return 1
            if redirects <= 4:
                return 0
            return -1
        except:
            return -1

    def StatusBarCust(self):
        try:
            return 1 if "onmouseover" in self.response.text else -1
        except:
            return -1

    def DisableRightClick(self):
        try:
            return 1 if "event.button==2" in self.response.text else -1
        except:
            return -1

    def UsingPopupWindow(self):
        try:
            return 1 if "alert(" in self.response.text else -1
        except:
            return -1

    def IframeRedirection(self):
        try:
            return 1 if "<iframe" in self.response.text else -1
        except:
            return -1

    def AgeofDomain(self):
        try:
            cre = self.whois_response.creation_date
            if isinstance(cre, list):
                cre = cre[0]
            today = date.today()
            age = (today.year - cre.year) * 12 + (today.month - cre.month)
            return 1 if age >= 6 else -1
        except:
            return -1

    def DNSRecording(self):
        return self.AgeofDomain()

    def WebsiteTraffic(self):
        try:
            data = urllib.request.urlopen(f"http://data.alexa.com/data?cli=10&dat=s&url={self.url}").read()
            rank = BeautifulSoup(data, "xml").find("REACH")["RANK"]
            return 1 if int(rank) < 100000 else 0
        except:
            return -1

    def PageRank(self):
        return -1

    def GoogleIndex(self):
        try:
            return 1 if list(search(self.url, num_results=5)) else -1
        except:
            return 1

    def LinksPointingToPage(self):
        try:
            count = len(re.findall(r"<a href=", self.response.text))
            if count == 0:
                return 1
            if count <= 2:
                return 0
            return -1
        except:
            return -1

    def StatsReport(self):
        try:
            ip = socket.gethostbyname(self.domain)
            return -1 if ip.startswith("10.") else 1
        except:
            return 1

    def getFeaturesList(self):
        return self.features
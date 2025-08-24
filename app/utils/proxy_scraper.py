import requests
import time
import random
import string
import logging
from datetime import datetime, timedelta

# Logging configuration
logging.basicConfig(filename='proxy_scraper.log', level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

PROXY_LIST_URLS = [
    'https://www.socks-proxy.net/',
    'https://free-proxy-list.net/',
    'https://www.proxyscrape.com/free-proxy-list'
]

def fetch_proxies():
    proxies = []
    for url in PROXY_LIST_URLS:
        try:
            response = requests.get(url)
            response.raise_for_status()
            proxies.extend(response.text.split('\n'))
        except requests.RequestException as e:
            logging.error(f"Error fetching proxy list from {url}: {e}")
    return list(set(proxies))  # Remove duplicates

def validate_proxy(proxy):
    try:
        response = requests.get('http://api.ipify.org?format=json', proxies={'http': proxy, 'https': proxy}, timeout=5)
        if response.status_code == 200:
            return True
    except requests.RequestException:
        return False

def get_best_proxy(proxies):
    valid_proxies = [proxy for proxy in proxies if validate_proxy(proxy)]
    if valid_proxies:
        return random.choice(valid_proxies)
    return None

def main():
    while True:
        try:
            # Fetch and validate proxies
            proxies = fetch_proxies()
            best_proxy = get_best_proxy(proxies)

            if best_proxy:
                logging.info(f"Best proxy selected: {best_proxy}")
                with open('best_proxy.txt', 'w') as f:
                    f.write(best_proxy)
            else:
                logging.warning("No valid proxies found.")

            # Wait for 7 hours and 50 minutes before the next scrape
            time.sleep(28200)
        except Exception as e:
            logging.error(f"Unexpected error: {e}")
            time.sleep(3600)  # Wait for an hour before retrying

if __name__ == '__main__':
    main()
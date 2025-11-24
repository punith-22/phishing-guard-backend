const axios = require('axios');
const fetch = require('node-fetch');

class ScannerService {
  
  constructor() {
    this.googleKey = process.env.GOOGLE_SAFE_BROWSING_KEY;
    this.virusTotalKey = process.env.VIRUSTOTAL_API_KEY;
    this.whoisKey = process.env.WHOIS_API_KEY;
  }
  
  // Pattern-based checks (instant)
  instantSecurityCheck(url) {
    let score = 0;
    const flags = [];
    
    try {
      const urlObj = new URL(url);
      
      // 1. HTTPS (20 points)
      if (urlObj.protocol === 'https:') {
        score += 20;
      } else {
        flags.push('❌ No HTTPS encryption');
      }
      
      // 2. Suspicious domain extensions (20 points)
      const badTLDs = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top'];
      const hasBadTLD = badTLDs.some(tld => urlObj.hostname.endsWith(tld));
      if (!hasBadTLD) {
        score += 20;
      } else {
        flags.push('❌ Suspicious domain extension');
      }
      
      // 3. IP address check (15 points)
      const isIP = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(urlObj.hostname);
      if (!isIP) {
        score += 15;
      } else {
        flags.push('❌ Uses IP instead of domain');
      }
      
      // 4. Phishing keywords (20 points)
      const keywords = ['login', 'verify', 'account', 'secure', 'update'];
      const found = keywords.filter(k => url.toLowerCase().includes(k));
      if (found.length === 0) {
        score += 20;
      } else {
        flags.push(`❌ Phishing keywords: ${found.join(', ')}`);
      }
      
      // 5. URL length (15 points)
      if (url.length <= 75) {
        score += 15;
      } else {
        flags.push('❌ Suspiciously long URL');
      }
      
      // 6. Special characters (10 points)
      const specialChars = (url.match(/[@\-_&=%]/g) || []).length;
      if (specialChars <= 4) {
        score += 10;
      } else {
        flags.push('❌ Too many special characters');
      }
      
      return { score, maxScore: 100, flags };
    } catch (error) {
      return { score: 0, maxScore: 100, flags: ['❌ Invalid URL'] };
    }
  }
  
  // Google Safe Browsing check
  async checkGoogleSafeBrowsing(url) {
    if (!this.googleKey) {
      return { score: 0, maxScore: 100, checked: false, flags: [] };
    }
    
    try {
      const endpoint = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
      const response = await fetch(`${endpoint}?key=${this.googleKey}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'phishing-guard', clientVersion: '1.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }]
          }
        })
      });
      
      const data = await response.json();
      const matches = data.matches || [];
      
      if (matches.length > 0) {
        return {
          score: 0,
          maxScore: 100,
          checked: true,
          flags: [`❌ Flagged by Google: ${matches[0].threatType}`]
        };
      }
      
      return { score: 100, maxScore: 100, checked: true, flags: [] };
    } catch (error) {
      return { score: 50, maxScore: 100, checked: false, flags: [] };
    }
  }
  
  // VirusTotal check
  async checkVirusTotal(url) {
    if (!this.virusTotalKey) {
      return { score: 0, maxScore: 100, checked: false, flags: [] };
    }
    
    try {
      const urlId = Buffer.from(url).toString('base64').replace(/=/g, '');
      const response = await axios.get(
        `https://www.virustotal.com/api/v3/urls/${urlId}`,
        { headers: { 'x-apikey': this.virusTotalKey } }
      );
      
      const stats = response.data.data.attributes.last_analysis_stats;
      const malicious = stats.malicious || 0;
      const total = malicious + (stats.harmless || 0);
      
      let score = 100;
      const flags = [];
      
      if (malicious > 5) {
        score = 0;
        flags.push(`❌ ${malicious}/${total} vendors flagged as malicious`);
      } else if (malicious > 2) {
        score = 30;
        flags.push(`⚠️ ${malicious}/${total} vendors detected threats`);
      } else if (malicious > 0) {
        score = 70;
        flags.push(`⚠️ ${malicious}/${total} vendors suspicious`);
      }
      
      return { score, maxScore: 100, checked: true, flags };
    } catch (error) {
      if (error.response?.status === 404) {
        // Submit for analysis
        try {
          await axios.post(
            'https://www.virustotal.com/api/v3/urls',
            `url=${encodeURIComponent(url)}`,
            { headers: { 'x-apikey': this.virusTotalKey, 'Content-Type': 'application/x-www-form-urlencoded' } }
          );
        } catch (e) {}
        return { score: 70, maxScore: 100, checked: false, flags: ['ℹ️ Submitted for analysis'] };
      }
      return { score: 50, maxScore: 100, checked: false, flags: [] };
    }
  }
  
  // Domain age check
  async checkDomainAge(url) {
    if (!this.whoisKey) {
      return { score: 0, maxScore: 100, checked: false, flags: [], ageDays: 0 };
    }
    
    try {
      const domain = new URL(url).hostname;
      const response = await axios.get(
        'https://www.whoisxmlapi.com/whoisserver/WhoisService',
        { params: { apiKey: this.whoisKey, domainName: domain, outputFormat: 'JSON' } }
      );
      
      const whoisData = response.data.WhoisRecord;
      if (!whoisData?.createdDate) {
        return { score: 50, maxScore: 100, checked: false, flags: [], ageDays: 0 };
      }
      
      const created = new Date(whoisData.createdDate);
      const now = new Date();
      const ageDays = Math.floor((now - created) / (1000 * 60 * 60 * 24));
      
      let score = 100;
      const flags = [];
      
      if (ageDays < 30) {
        score = 0;
        flags.push(`❌ Domain only ${ageDays} days old`);
      } else if (ageDays < 90) {
        score = 40;
        flags.push(`⚠️ Domain only ${Math.floor(ageDays/30)} months old`);
      } else if (ageDays < 180) {
        score = 70;
      } else if (ageDays < 365) {
        score = 85;
      }
      
      return { score, maxScore: 100, checked: true, flags, ageDays };
    } catch (error) {
      return { score: 50, maxScore: 100, checked: false, flags: [], ageDays: 0 };
    }
  }
  
  // SSL check
  async checkSSL(url) {
    try {
      const urlObj = new URL(url);
      if (urlObj.protocol !== 'https:') {
        return {
          score: 0,
          maxScore: 100,
          checked: true,
          flags: ['❌ No SSL certificate (not HTTPS)']
        };
      }
      
      // For HTTPS URLs, give credit
      return { score: 100, maxScore: 100, checked: true, flags: [] };
    } catch (error) {
      return { score: 0, maxScore: 100, checked: false, flags: [] };
    }
  }
  
  // Main scan function
  async performCompleteScan(url) {
    console.log('\n🔍 Starting scan...');
    
    const [instant, google, virusTotal, domainAge, ssl] = await Promise.all([
      Promise.resolve(this.instantSecurityCheck(url)),
      this.checkGoogleSafeBrowsing(url),
      this.checkVirusTotal(url),
      this.checkDomainAge(url),
      this.checkSSL(url)
    ]);
    
    // Weighted scoring
    const weights = { instant: 0.20, google: 0.35, virusTotal: 0.25, domainAge: 0.15, ssl: 0.05 };
    
    const finalScore = Math.round(
      (instant.score / instant.maxScore * 100 * weights.instant) +
      (google.score / google.maxScore * 100 * weights.google) +
      (virusTotal.score / virusTotal.maxScore * 100 * weights.virusTotal) +
      (domainAge.score / domainAge.maxScore * 100 * weights.domainAge) +
      (ssl.score / ssl.maxScore * 100 * weights.ssl)
    );
    
    // Collect all flags
    const allFlags = [
      ...instant.flags,
      ...google.flags,
      ...virusTotal.flags,
      ...domainAge.flags,
      ...ssl.flags
    ];
    
    // Determine level
    let level, message;
    if (finalScore >= 85) {
      level = 'safe';
      message = '✅ This link appears safe';
    } else if (finalScore >= 70) {
      level = 'low-risk';
      message = '⚠️ Minor concerns detected';
    } else if (finalScore >= 50) {
      level = 'warning';
      message = '⚠️ Potential risks detected';
    } else if (finalScore >= 30) {
      level = 'high-risk';
      message = '🚨 High risk detected';
    } else {
      level = 'danger';
      message = '🛑 Critical threat detected!';
    }
    
    return {
      url,
      finalScore,
      level,
      message,
      flags: allFlags,
      details: {
        instantCheck: { score: instant.score, percentage: Math.round(instant.score/instant.maxScore*100) },
        googleSafeBrowsing: { score: google.score, percentage: Math.round(google.score/google.maxScore*100), checked: google.checked },
        virusTotal: { score: virusTotal.score, percentage: Math.round(virusTotal.score/virusTotal.maxScore*100), checked: virusTotal.checked },
        domainAge: { score: domainAge.score, percentage: Math.round(domainAge.score/domainAge.maxScore*100), ageDays: domainAge.ageDays, checked: domainAge.checked },
        ssl: { score: ssl.score, percentage: Math.round(ssl.score/ssl.maxScore*100), checked: ssl.checked }
      }
    };
  }
}

module.exports = new ScannerService();
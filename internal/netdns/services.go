package netdns

import "strings"

// Service is what a website name belongs to.
type Service struct {
	Name     string `json:"name"`
	Category string `json:"category"`
}

// services maps domain suffixes to the service they belong to. The longest
// matching suffix wins, so "music.youtube.com" can differ from "youtube.com".
var services = map[string]Service{}

func add(name, cat string, suffixes ...string) {
	for _, s := range suffixes {
		services[s] = Service{name, cat}
	}
}

func init() {
	add("YouTube", "Video", "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com")
	add("YouTube Music", "Music", "music.youtube.com")
	add("Netflix", "Video", "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net")
	add("Prime Video", "Video", "primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "media-amazon.com")
	add("Disney+", "Video", "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com")
	add("Twitch", "Video", "twitch.tv", "ttvnw.net", "jtvnw.net")
	add("Hulu", "Video", "hulu.com", "hulustream.com")
	add("Max", "Video", "max.com", "hbomax.com")
	add("Crunchyroll", "Video", "crunchyroll.com", "vrv.co")
	add("Plex", "Video", "plex.tv", "plex.direct")
	add("Roku", "Video", "roku.com", "ravm.tv")
	add("Spotify", "Music", "spotify.com", "scdn.co", "spotifycdn.com", "spclient.wg.spotify.com")
	add("Apple Music", "Music", "music.apple.com")
	add("SoundCloud", "Music", "soundcloud.com", "sndcdn.com")
	add("Facebook", "Social", "facebook.com", "fbcdn.net", "fb.com", "facebook.net", "fbsbx.com")
	add("Instagram", "Social", "instagram.com", "cdninstagram.com")
	add("TikTok", "Social", "tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com", "tiktokcdn-us.com", "ttwstatic.com")
	add("X (Twitter)", "Social", "twitter.com", "x.com", "twimg.com", "t.co")
	add("Snapchat", "Social", "snapchat.com", "snap-dev.net", "sc-cdn.net", "snapkit.com")
	add("Reddit", "Social", "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com")
	add("Pinterest", "Social", "pinterest.com", "pinimg.com")
	add("LinkedIn", "Social", "linkedin.com", "licdn.com")
	add("Threads", "Social", "threads.net", "threads.com")
	add("Bluesky", "Social", "bsky.app", "bsky.social", "bsky.network")
	add("WhatsApp", "Messaging", "whatsapp.com", "whatsapp.net", "wa.me")
	add("Messenger", "Messaging", "messenger.com")
	add("Telegram", "Messaging", "telegram.org", "t.me", "telegram.me", "telesco.pe")
	add("Signal", "Messaging", "signal.org", "whispersystems.org", "signal.art")
	add("Discord", "Messaging", "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media")
	add("Slack", "Work", "slack.com", "slack-edge.com", "slack-msgs.com")
	add("Zoom", "Work", "zoom.us", "zoom.com", "zoomgov.com")
	add("Microsoft Teams", "Work", "teams.microsoft.com", "teams.live.com", "skype.com")
	add("Microsoft 365", "Work", "office.com", "office.net", "office365.com", "sharepoint.com", "onedrive.com", "outlook.com", "outlook.office.com")
	add("Google Workspace", "Work", "docs.google.com", "drive.google.com", "mail.google.com", "meet.google.com", "calendar.google.com")
	add("Notion", "Work", "notion.so", "notion.com")
	add("GitHub", "Work", "github.com", "githubusercontent.com", "githubassets.com", "github.io")
	add("ChatGPT", "AI", "openai.com", "chatgpt.com", "oaiusercontent.com", "oaistatic.com")
	add("Claude", "AI", "claude.ai", "anthropic.com", "claude.com")
	add("Gemini", "AI", "gemini.google.com", "aistudio.google.com")
	add("Copilot", "AI", "copilot.microsoft.com")
	add("Perplexity", "AI", "perplexity.ai")
	add("Hugging Face", "AI", "huggingface.co", "hf.co")
	add("Google Search", "Search", "google.com", "gstatic.com", "googleapis.com", "google.ca", "google.co.uk", "googleusercontent.com", "ggpht.com")
	add("Bing", "Search", "bing.com", "bing.net")
	add("DuckDuckGo", "Search", "duckduckgo.com")
	add("Amazon", "Shopping", "amazon.com", "amazon.ca", "amazon.co.uk", "ssl-images-amazon.com", "amazon-adsystem.com")
	add("eBay", "Shopping", "ebay.com", "ebayimg.com", "ebay.ca")
	add("AliExpress", "Shopping", "aliexpress.com", "alicdn.com", "aliexpress.us")
	add("Temu", "Shopping", "temu.com", "kwcdn.com")
	add("Shein", "Shopping", "shein.com", "ltwebstatic.com")
	add("Etsy", "Shopping", "etsy.com", "etsystatic.com")
	add("Walmart", "Shopping", "walmart.com", "walmart.ca", "walmartimages.com")
	add("Steam", "Gaming", "steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net")
	add("Epic Games", "Gaming", "epicgames.com", "unrealengine.com", "epicgames.dev", "fortnite.com")
	add("Roblox", "Gaming", "roblox.com", "rbxcdn.com", "rbx.com")
	add("Minecraft", "Gaming", "minecraft.net", "mojang.com", "minecraftservices.com")
	add("PlayStation", "Gaming", "playstation.com", "playstation.net", "sonyentertainmentnetwork.com")
	add("Xbox", "Gaming", "xbox.com", "xboxlive.com", "xboxservices.com", "xbox.net")
	add("Nintendo", "Gaming", "nintendo.com", "nintendo.net", "nintendowifi.net")
	add("Riot Games", "Gaming", "riotgames.com", "leagueoflegends.com", "riotcdn.net")
	add("Battle.net", "Gaming", "battle.net", "blizzard.com", "blzstatic.com")
	add("EA", "Gaming", "ea.com", "origin.com")
	add("Apple", "System", "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "cdn-apple.com", "aaplimg.com", "icloud-content.com", "apple.news")
	add("Microsoft", "System", "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com", "live.com", "msn.com", "azureedge.net", "msedge.net", "bingapis.com", "microsoftonline.com")
	add("Android and Google services", "System", "android.com", "googleapis.cn", "gvt1.com", "gvt2.com", "android.clients.google.com", "connectivitycheck.gstatic.com", "play.googleapis.com", "googleplay.com")
	add("Samsung", "System", "samsung.com", "samsungcloud.com", "samsungapps.com", "samsungosp.com", "samsungqbe.com")
	add("Ubuntu and Linux updates", "System", "ubuntu.com", "canonical.com", "snapcraft.io", "fedoraproject.org", "debian.org", "archlinux.org", "flathub.org")
	add("Amazon Alexa", "Smart home", "alexa.com", "amazonalexa.com", "avs-alexa-na.amazon.com")
	add("Google Home and Nest", "Smart home", "nest.com", "home.nest.com", "googlehome.com")
	add("Tuya smart devices", "Smart home", "tuya.com", "tuyaus.com", "tuyaeu.com")
	add("Ring", "Smart home", "ring.com")
	add("Philips Hue", "Smart home", "meethue.com")
	add("TP-Link", "Smart home", "tplinkcloud.com", "tp-link.com", "tplinkra.com")
	add("Google Ads", "Ads and tracking", "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "googletagservices.com")
	add("Google Analytics", "Ads and tracking", "google-analytics.com", "googletagmanager.com", "analytics.google.com")
	add("Facebook tracking", "Ads and tracking", "connect.facebook.net", "graph.facebook.com")
	add("Ad networks", "Ads and tracking", "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net", "adsrvr.org", "applovin.com", "unityads.unity3d.com", "moatads.com", "scorecardresearch.com", "quantserve.com", "hotjar.com", "mixpanel.com", "segment.io", "branch.io", "appsflyer.com", "adjust.com", "app-measurement.com", "crashlytics.com")
	add("Cloudflare", "Network", "cloudflare.com", "cloudflare-dns.com", "one.one.one.one", "cloudflareinsights.com")
	add("Akamai CDN", "Network", "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "edgekey.net", "edgesuite.net")
	add("Fastly CDN", "Network", "fastly.net", "fastlylb.net")
	add("Amazon Web Services", "Network", "amazonaws.com", "cloudfront.net", "awsstatic.com")
	add("Google Cloud", "Network", "googleusercontent.com", "appspot.com", "run.app", "cloudfunctions.net")
	add("Microsoft Azure", "Network", "azure.com", "azurewebsites.net", "trafficmanager.net", "cloudapp.net", "windows.net")
	add("Wikipedia", "Reading", "wikipedia.org", "wikimedia.org", "wiktionary.org")
	add("News", "Reading", "cnn.com", "bbc.com", "bbc.co.uk", "nytimes.com", "theguardian.com", "reuters.com", "apnews.com", "cbc.ca", "foxnews.com", "washingtonpost.com", "bloomberg.com")
	add("PayPal", "Money", "paypal.com", "paypalobjects.com")
	add("Banking", "Money", "stripe.com", "visa.com", "mastercard.com", "rbc.com", "td.com", "scotiabank.com", "bmo.com", "cibc.com", "chase.com", "bankofamerica.com", "wellsfargo.com")
	add("Dropbox", "Cloud storage", "dropbox.com", "dropboxapi.com", "dropboxstatic.com")
	add("Google Drive", "Cloud storage", "drive.google.com", "googledrive.com")
	add("Mega", "Cloud storage", "mega.nz", "mega.io")
	add("NTP time", "System", "pool.ntp.org", "time.windows.com", "time.apple.com", "ntp.org")
}

// localSuffixes are names that never leave the home network.
var localSuffixes = []string{".local", ".lan", ".home", ".arpa", ".localdomain", ".internal", ".home.arpa"}

// Local reports names that stay on the home network (printers, routers,
// reverse lookups) rather than websites.
func Local(d string) bool {
	if !strings.Contains(d, ".") {
		return true
	}
	for _, s := range localSuffixes {
		if strings.HasSuffix(d, s) {
			return true
		}
	}
	return false
}

// Classify names the service a domain belongs to. Unknown domains get their
// site name (example.com) and the category "Other".
func Classify(domain string) Service {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	if Local(d) {
		return Service{"Home network", "Local"}
	}
	for s := d; s != ""; {
		if v, ok := services[s]; ok {
			return v
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			break
		}
		s = s[i+1:]
	}
	return Service{Site(d), "Other"}
}

// twoPart are public suffixes with two labels, so the site of
// "news.bbc.co.uk" is "bbc.co.uk", not "co.uk".
var twoPart = map[string]bool{"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "com.au": true, "net.au": true, "org.au": true,
	"co.jp": true, "co.nz": true, "co.in": true, "com.br": true, "com.cn": true, "com.mx": true, "co.za": true, "com.tr": true, "com.sg": true,
	"qc.ca": true, "on.ca": true, "com.bd": true, "github.io": true, "herokuapp.com": true, "blogspot.com": true, "cloudfront.net": true, "amazonaws.com": true}

// Site returns the registrable part of a domain: "www.example.com" gives
// "example.com".
func Site(domain string) string {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	if twoPart[strings.Join(parts[len(parts)-2:], ".")] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

package monitor

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nezhahq/agent/model"
	"github.com/nezhahq/agent/pkg/logger"
	"github.com/nezhahq/agent/pkg/util"
	pb "github.com/nezhahq/agent/proto"
)

const geoIPResponseBodyLimit = 64 * 1024

var (
	cfList = []string{
		"https://blog.cloudflare.com/cdn-cgi/trace",
		"https://developers.cloudflare.com/cdn-cgi/trace",
		"https://hostinger.com/cdn-cgi/trace",
		"https://ahrefs.com/cdn-cgi/trace",
	}
	httpClientV4 = util.NewSingleStackHTTPClient(time.Second*20, time.Second*5, time.Second*10, false)
	httpClientV6 = util.NewSingleStackHTTPClient(time.Second*20, time.Second*5, time.Second*10, true)
	fetchIPProbe = fetchIPWithContext

	retryTimes         int
	failedStartedAt    time.Time
	latestRetryAt      time.Time
	geoQueryIP         string
	lastIPv4, lastIPv6 string
	countryCode        string
	geoIPChanged       = true
	geoIPFetchLock     sync.Mutex
	geoIPLock          sync.RWMutex
)

// UpdateIP 按设置时间间隔更新IP地址的缓存
func FetchIP(config *model.AgentConfig, useIPv6CountryCode bool) *pb.GeoIP {
	logger.Println("正在更新本地缓存IP信息")
	geoIPFetchLock.Lock()
	defer geoIPFetchLock.Unlock()

	geoIPLock.Lock()
	if retryTimes > 2 && time.Now().Before(latestRetryAt.Add(latestRetryAt.Sub(failedStartedAt)*time.Duration(2))) {
		// The dashboard substitutes its connection address for an empty pair.
		// Recovery must resend even the exact pair seen before that fallback.
		lastIPv4, lastIPv6 = "", ""
		geoIPLock.Unlock()
		logger.Println("IP地址获取失败次数过多，fallback到agent连接IP")
		return &pb.GeoIP{
			Use6: false,
			Ip: &pb.IP{
				Ipv4: "",
				Ipv6: "",
			},
		}
	}
	geoIPLock.Unlock()

	var ipv4, ipv6 string
	endpoints := cfList
	if config != nil && len(config.CustomIPApi) > 0 {
		endpoints = config.CustomIPApi
	}
	probe := fetchIPProbe
	// The report deadline must also stop each HTTP lookup, not just abandon
	// its result and leave the only worker busy until every endpoint expires.
	pair, err := boundedProbe(context.Background(), &ipBusy, 8*time.Second, func(ctx context.Context) ([2]string, error) {
		var result [2]string
		var wg sync.WaitGroup
		wg.Go(func() { result[0] = probe(ctx, endpoints, false) })
		wg.Go(func() { result[1] = probe(ctx, endpoints, true) })
		wg.Wait()
		return result, nil
	})
	if err == errProbeBusy {
		return nil
	}
	ipv4, ipv6 = pair[0], pair[1]

	geoIPLock.Lock()
	defer geoIPLock.Unlock()
	// The country-code address is not the entire reported address pair.
	// Never reuse an old successful lookup to acknowledge an empty result.
	if ipv4 != "" || ipv6 != "" {
		geoIPChanged = geoIPChanged || ipv4 != lastIPv4 || ipv6 != lastIPv6
		lastIPv4, lastIPv6 = ipv4, ipv6
	}
	if ipv6 != "" && (useIPv6CountryCode || ipv4 == "") {
		geoIPChanged = geoQueryIP != ipv6 || geoIPChanged
		geoQueryIP = ipv6
	} else if ipv4 != "" {
		geoIPChanged = geoQueryIP != ipv4 || geoIPChanged
		geoQueryIP = ipv4
	}

	if ipv4 != "" || ipv6 != "" {
		retryTimes = 0
		return &pb.GeoIP{
			Use6: useIPv6CountryCode,
			Ip: &pb.IP{
				Ipv4: ipv4,
				Ipv6: ipv6,
			},
		}
	}

	retryTimes++
	now := time.Now()
	latestRetryAt = now

	if retryTimes == 1 {
		failedStartedAt = now
	}

	return nil
}

func GeoIPChanged() bool {
	geoIPLock.RLock()
	defer geoIPLock.RUnlock()
	return geoIPChanged
}

func MarkGeoIPReported(reportedCountryCode string) {
	geoIPLock.Lock()
	defer geoIPLock.Unlock()
	countryCode = reportedCountryCode
	geoIPChanged = false
}

func CachedCountryCode() string {
	geoIPLock.RLock()
	defer geoIPLock.RUnlock()
	return countryCode
}

func fetchIP(servers []string, isV6 bool) string {
	return fetchIPWithContext(context.Background(), servers, isV6)
}

func fetchIPWithContext(ctx context.Context, servers []string, isV6 bool) string {
	var ip string
	client := httpClientV4
	if isV6 {
		client = httpClientV6
	}

	// 双栈支持参差不齐，不能随机请求，有些 IPv6 取不到 IP
	for _, server := range servers {
		if ctx.Err() != nil {
			return ""
		}
		resp, err := httpGetWithContext(ctx, client, server)
		// 遇到单栈机器提前退出
		if err != nil && strings.Contains(err.Error(), "no route to host") {
			return ip
		}
		if err == nil {
			// Do not consume upgraded sockets or treat an error page as an IP.
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				_ = resp.Body.Close()
				continue
			}
			// 读失败也必须关闭 body，否则连接不会归还连接池；同时限制读取量，
			// 这些第三方端点返回的只是一个 IP 或几行 trace 文本。
			body, err := io.ReadAll(io.LimitReader(resp.Body, geoIPResponseBodyLimit+1))
			resp.Body.Close()
			if err != nil || len(body) > geoIPResponseBodyLimit {
				continue
			}

			bodyStr := string(body)
			var newIP string

			if !strings.Contains(bodyStr, "ip=") {
				newIP = strings.TrimSpace(strings.ReplaceAll(bodyStr, "\n", ""))
			} else {
				lines := strings.Split(bodyStr, "\n")
				for _, line := range lines {
					if strings.HasPrefix(line, "ip=") {
						newIP = strings.TrimPrefix(line, "ip=")
						break
					}
				}
			}
			parsedIP := net.ParseIP(newIP)
			// 没取到 v6 IP
			if isV6 && (parsedIP == nil || parsedIP.To4() != nil) {
				continue
			}
			// 没取到 v4 IP
			if !isV6 && (parsedIP == nil || parsedIP.To4() == nil) {
				continue
			}
			ip = newIP
			return ip
		}
	}
	return ip
}

func httpGetWithUA(client *http.Client, url string) (*http.Response, error) {
	return httpGetWithContext(context.Background(), client, url)
}

func httpGetWithContext(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Add("User-Agent", util.MacOSChromeUA)
	return client.Do(req)
}

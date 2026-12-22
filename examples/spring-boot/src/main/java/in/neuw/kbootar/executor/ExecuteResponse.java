package in.neuw.kbootar.executor;

import java.util.List;
import java.util.Map;

public record ExecuteResponse(
        int status,
        Map<String, String> headers,
        List<String> setCookies,
        String body,
        long durationMs,
        String resolvedUrl,
        String httpVersion
) {}

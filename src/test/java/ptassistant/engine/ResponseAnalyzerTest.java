package ptassistant.engine;

import burp.api.montoya.http.message.params.HttpParameterType;
import org.junit.jupiter.api.Test;
import ptassistant.MontoyaTestSupport;
import ptassistant.model.EndpointTarget;
import ptassistant.model.ScanResultItem;
import ptassistant.model.TargetParameter;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ResponseAnalyzerTest {
    @Test
    void droppedConnectionIsLow() {
        MontoyaTestSupport.ensureMockFactoryInstalled();
        var param = new TargetParameter("doc", "a", HttpParameterType.URL);
        var request = MontoyaTestSupport.mockRequest("example.org", 80, false, "GET", "/", List.of(), Map.of());
        var item = new ScanResultItem("worker", new EndpointTarget(request, List.of(param)), param,
                "a", request, MontoyaTestSupport.mockResponse(0, "text/plain", ""), 1L);

        ResponseAnalyzer.evaluate(item, null, null);

        assertEquals(0, item.getStatusCode());
        assertEquals(ScanResultItem.TIER_LOW, item.getFlag());
        assertEquals("Connection dropped / No HTTP response (HTTP 0)", item.getReason());
    }
}

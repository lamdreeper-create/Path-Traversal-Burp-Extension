package ptassistant.ui;

import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import ptassistant.MontoyaTestSupport;
import ptassistant.engine.RequestMutator;
import ptassistant.model.EndpointTarget;
import ptassistant.model.HiddenParamResult;
import ptassistant.model.TargetParameter;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Kiểm thử Handoff sang bảng 1B. Injectable Inputs (SelectableInputTableModel)
 * và khả năng gắn tham số mới + biến đổi tiếp của RequestMutator.
 */
class HiddenParamHandoffTest {

    @BeforeAll
    static void setupFactory() {
        MontoyaTestSupport.ensureMockFactoryInstalled();
    }

    @Test
    void requestMutatorAddsNewUrlAndBodyParamsAndUpdatesExistingParams() {
        // 1. URL param chưa tồn tại -> withAddedParameters
        HttpRequest getZeroParam = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "GET", "/index.php", List.of(), Map.of());
        TargetParameter viewParam = new TargetParameter("view", "pt_probe_value", HttpParameterType.URL);

        HttpRequest addedUrlReq = RequestMutator.mutateParameter(getZeroParam, viewParam, "pt_probe_value");
        assertTrue(addedUrlReq.hasParameter("view", HttpParameterType.URL));
        assertEquals("pt_probe_value", addedUrlReq.parameters(HttpParameterType.URL).get(0).value());

        // Biến đổi tiếp lần 2 trên request đã có tham số -> withUpdatedParameters (không tạo trùng tham số)
        HttpRequest updatedUrlReq = RequestMutator.mutateParameter(addedUrlReq, viewParam, "../../etc/passwd");
        assertEquals(1, updatedUrlReq.parameters(HttpParameterType.URL).size());
        assertEquals("../../etc/passwd", updatedUrlReq.parameters(HttpParameterType.URL).get(0).value());

        // 2. BODY param chưa tồn tại + thiếu Content-Type -> tự gắn Content-Type form-urlencoded và escape & / =
        HttpRequest postNoCt = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "POST", "/submit", List.of(), Map.of());
        TargetParameter bodyParam = new TargetParameter("template", "pt_probe_value", HttpParameterType.BODY);

        HttpRequest addedBodyReq = RequestMutator.mutateParameter(postNoCt, bodyParam, "a&b=c%2f");
        assertEquals("application/x-www-form-urlencoded", addedBodyReq.headerValue("Content-Type"));
        assertTrue(addedBodyReq.hasParameter("template", HttpParameterType.BODY));
        assertEquals("a%26b%3Dc%2f", addedBodyReq.parameters(HttpParameterType.BODY).get(0).value());
    }

    @Test
    void appendDiscoveredParametersPreservesExistingDeduplicatesAndProducesScannableTargets() {
        SelectableInputTableModel model = new SelectableInputTableModel();

        // Nạp sẵn 1 dòng hiện hữu (GET /index.php param existing)
        TargetParameter existingParam = new TargetParameter("existing", "home", HttpParameterType.URL);
        HttpRequest existingReq = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "GET", "/index.php",
                List.of(MontoyaTestSupport.mockParsedParam("existing", "home", HttpParameterType.URL)),
                Map.of()
        );
        EndpointTarget existingEndpoint = new EndpointTarget(existingReq, List.of(existingParam));
        model.setTargets(List.of(existingEndpoint));
        assertEquals(1, model.getTotalRowCount());

        // Tạo ứng viên ẩn từ endpoint 0-param GET /index.php và POST /submit
        HttpRequest zeroGetReq = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "GET", "/index.php", List.of(), Map.of());
        EndpointTarget zeroGetTarget = new EndpointTarget(zeroGetReq, List.of());

        HttpRequest zeroPostReq = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "POST", "/submit", List.of(), Map.of());
        EndpointTarget zeroPostTarget = new EndpointTarget(zeroPostReq, List.of());

        HiddenParamResult dupWithExisting = new HiddenParamResult(
                "app.local", zeroGetTarget, "GET /index.php", "existing", HttpParameterType.URL,
                "pt_probe_value", HiddenParamResult.Confidence.LIKELY, 200, 200, 100, 20,
                "Duplicate with existing row", zeroGetReq, null, null);

        HiddenParamResult newUrlParam = new HiddenParamResult(
                "app.local", zeroGetTarget, "GET /index.php", "view", HttpParameterType.URL,
                "pt_probe_value", HiddenParamResult.Confidence.LIKELY, 200, 200, 500, 400,
                "Length Δ +400B (verified)", zeroGetReq, null, null);

        HiddenParamResult dupWithinBatch = new HiddenParamResult(
                "app.local", zeroGetTarget, "GET /index.php", "view", HttpParameterType.URL,
                "pt_probe_value", HiddenParamResult.Confidence.LIKELY, 200, 200, 500, 400,
                "Duplicate within same batch", zeroGetReq, null, null);

        HiddenParamResult newBodyParam = new HiddenParamResult(
                "app.local", zeroPostTarget, "POST /submit", "template", HttpParameterType.BODY,
                "pt_probe_value", HiddenParamResult.Confidence.LIKELY, 200, 200, 700, 600,
                "Length Δ +600B (verified)", zeroPostReq, null, null);

        int added = model.appendDiscoveredParameters(
                List.of(dupWithExisting, newUrlParam, dupWithinBatch, newBodyParam));

        assertEquals(2, added, "Chỉ được thêm 2 tham số mới ('view' và 'template'), bỏ qua 2 mục trùng lặp");
        assertEquals(3, model.getTotalRowCount(), "Dòng cũ phải được giữ nguyên (1 cũ + 2 mới = 3)");
        assertEquals(3, model.getSelectedRowCount(), "Tất cả các tham số mới thêm phải được tick Inject? = true");

        // Kiểm tra thứ tự dòng giữ nguyên dòng cũ ở index 0
        assertEquals("existing", model.getValueAt(0, 5));
        assertEquals("view", model.getValueAt(1, 5));
        assertEquals("URL", model.getValueAt(1, 6));
        assertEquals("template", model.getValueAt(2, 5));
        assertEquals("BODY", model.getValueAt(2, 6));

        // Kiểm tra buildSelectedEndpointTargets() sinh ra EndpointTarget sẵn sàng cho RequestMutator quét tiếp
        List<EndpointTarget> scanTargets = model.buildSelectedEndpointTargets();
        assertEquals(3, scanTargets.size());

        EndpointTarget viewTarget = scanTargets.get(1);
        TargetParameter viewTargetParam = viewTarget.getParameters().get(0);
        assertTrue(viewTarget.getBaseRequest().hasParameter("view", HttpParameterType.URL));
        HttpRequest mutatedForScan = RequestMutator.mutateParameter(
                viewTarget.getBaseRequest(), viewTargetParam, "../sample_check_3");
        assertEquals("../sample_check_3", mutatedForScan.parameters(HttpParameterType.URL).get(0).value());

        EndpointTarget bodyTarget = scanTargets.get(2);
        TargetParameter bodyTargetParam = bodyTarget.getParameters().get(0);
        assertTrue(bodyTarget.getBaseRequest().hasParameter("template", HttpParameterType.BODY));
        assertEquals("application/x-www-form-urlencoded", bodyTarget.getBaseRequest().headerValue("Content-Type"));
        HttpRequest mutatedBodyForScan = RequestMutator.mutateParameter(
                bodyTarget.getBaseRequest(), bodyTargetParam, "folder/sample_4");
        assertEquals("folder/sample_4", mutatedBodyForScan.parameters(HttpParameterType.BODY).get(0).value());
    }

    @Test
    void baselineEngineCapturesErrorBaselineForDiscoveredHiddenParameters() {
        burp.api.montoya.http.Http httpMock = (burp.api.montoya.http.Http) java.lang.reflect.Proxy.newProxyInstance(
                HiddenParamHandoffTest.class.getClassLoader(),
                new Class<?>[]{burp.api.montoya.http.Http.class},
                (p, m, a) -> {
                    if ("sendRequest".equals(m.getName()) && a != null && a.length >= 1) {
                        HttpRequest sentReq = (HttpRequest) a[0];
                        String val = sentReq.parameters().isEmpty() ? "" : sentReq.parameters().get(0).value();
                        burp.api.montoya.http.message.responses.HttpResponse resp =
                                MontoyaTestSupport.mockResponse(404, "text/plain", "Not found: " + val);
                        return java.lang.reflect.Proxy.newProxyInstance(
                                HiddenParamHandoffTest.class.getClassLoader(),
                                new Class<?>[]{burp.api.montoya.http.message.HttpRequestResponse.class},
                                (rp, rm, ra) -> switch (rm.getName()) {
                                    case "request" -> sentReq;
                                    case "response" -> resp;
                                    case "hasResponse" -> true;
                                    default -> null;
                                }
                        );
                    }
                    return null;
                }
        );
        burp.api.montoya.logging.Logging loggingMock = (burp.api.montoya.logging.Logging) java.lang.reflect.Proxy.newProxyInstance(
                HiddenParamHandoffTest.class.getClassLoader(),
                new Class<?>[]{burp.api.montoya.logging.Logging.class},
                (p, m, a) -> null
        );
        burp.api.montoya.MontoyaApi api = (burp.api.montoya.MontoyaApi) java.lang.reflect.Proxy.newProxyInstance(
                HiddenParamHandoffTest.class.getClassLoader(),
                new Class<?>[]{burp.api.montoya.MontoyaApi.class},
                (p, m, a) -> switch (m.getName()) {
                    case "http" -> httpMock;
                    case "logging" -> loggingMock;
                    default -> null;
                }
        );

        HttpRequest zeroPostReq = MontoyaTestSupport.mockRequest(
                "app.local", 80, false, "POST", "/submit", List.of(), Map.of());
        TargetParameter hiddenBodyParam = new TargetParameter("template", "pt_probe_value", HttpParameterType.BODY);

        ptassistant.engine.BaselineEngine baselineEngine = new ptassistant.engine.BaselineEngine();
        ptassistant.model.BaselineProfile errProfile = baselineEngine.captureErrorBaseline(
                api, zeroPostReq, hiddenBodyParam, 5000L);

        assertNotNull(errProfile, "BaselineEngine.captureErrorBaseline phải hoạt động trơn tru trên tham số ẩn chưa có trong request gốc");
        assertEquals(404, errProfile.getStatusCode());
        assertEquals(1, errProfile.getReflectionCount(), "Phải phát hiện đúng chuỗi thăm dò error baseline bị phản xạ");
    }

    @Test
    void hiddenParamPanelAndMainTabPanelInitializeAndHandoffCleanly() throws Exception {
        if (java.awt.GraphicsEnvironment.isHeadless()) {
            return;
        }
        burp.api.montoya.ui.editor.HttpRequestEditor reqEd =
                (burp.api.montoya.ui.editor.HttpRequestEditor) java.lang.reflect.Proxy.newProxyInstance(
                        HiddenParamHandoffTest.class.getClassLoader(),
                        new Class<?>[]{burp.api.montoya.ui.editor.HttpRequestEditor.class},
                        (p, m, a) -> "uiComponent".equals(m.getName()) ? new javax.swing.JPanel() : null
                );
        burp.api.montoya.ui.editor.HttpResponseEditor respEd =
                (burp.api.montoya.ui.editor.HttpResponseEditor) java.lang.reflect.Proxy.newProxyInstance(
                        HiddenParamHandoffTest.class.getClassLoader(),
                        new Class<?>[]{burp.api.montoya.ui.editor.HttpResponseEditor.class},
                        (p, m, a) -> "uiComponent".equals(m.getName()) ? new javax.swing.JPanel() : null
                );
        burp.api.montoya.ui.UserInterface uiMock =
                (burp.api.montoya.ui.UserInterface) java.lang.reflect.Proxy.newProxyInstance(
                        HiddenParamHandoffTest.class.getClassLoader(),
                        new Class<?>[]{burp.api.montoya.ui.UserInterface.class},
                        (p, m, a) -> switch (m.getName()) {
                            case "createHttpRequestEditor" -> reqEd;
                            case "createHttpResponseEditor" -> respEd;
                            default -> null;
                        }
                );
        burp.api.montoya.logging.Logging loggingMock =
                (burp.api.montoya.logging.Logging) java.lang.reflect.Proxy.newProxyInstance(
                        HiddenParamHandoffTest.class.getClassLoader(),
                        new Class<?>[]{burp.api.montoya.logging.Logging.class},
                        (p, m, a) -> null
                );
        burp.api.montoya.MontoyaApi api =
                (burp.api.montoya.MontoyaApi) java.lang.reflect.Proxy.newProxyInstance(
                        HiddenParamHandoffTest.class.getClassLoader(),
                        new Class<?>[]{burp.api.montoya.MontoyaApi.class},
                        (p, m, a) -> switch (m.getName()) {
                            case "userInterface" -> uiMock;
                            case "logging" -> loggingMock;
                            default -> null;
                        }
                );

        MainTabPanel mainTab = new MainTabPanel(api, new ptassistant.engine.TestInputManager());
        ptassistant.engine.HiddenParamMiner miner = new ptassistant.engine.HiddenParamMiner(
                (r, t) -> new ptassistant.engine.HiddenParamMiner.ProbeResponse(200, "text/plain", "ok", 2, r, null, false));
        HiddenParamPanel hiddenPanel = new HiddenParamPanel(api, new ptassistant.engine.ParamWordlistManager(), miner);

        HttpRequest zeroReq = MontoyaTestSupport.mockRequest("ui.local", 80, false, "GET", "/home", List.of(), Map.of());
        HttpRequest paramReq = MontoyaTestSupport.mockRequest("ui.local", 80, false, "GET", "/item",
                List.of(MontoyaTestSupport.mockParsedParam("id", "1", HttpParameterType.URL)), Map.of());

        EndpointTarget zeroEp = new EndpointTarget(zeroReq, List.of());
        EndpointTarget paramEp = new EndpointTarget(paramReq, List.of(new TargetParameter("id", "1", HttpParameterType.URL)));

        hiddenPanel.loadCandidateEndpoints(List.of(zeroEp, paramEp));
        javax.swing.SwingUtilities.invokeAndWait(() -> {});

        HiddenParamResult discovered = new HiddenParamResult(
                "ui.local", zeroEp, "GET /home", "view", HttpParameterType.URL,
                "pt_probe_value", HiddenParamResult.Confidence.LIKELY, 200, 200, 300, 250,
                "Length Δ +250B (verified)", zeroReq, null, null);

        int added = mainTab.appendDiscoveredParameters(List.of(discovered));
        assertEquals(1, added);
        int addedAgain = mainTab.appendDiscoveredParameters(List.of(discovered));
        assertEquals(0, addedAgain, "Không được thêm trùng lặp khi bấm handoff lần 2");

        mainTab.disposeAuxWindows();
        miner.shutdown();
        javax.swing.SwingUtilities.invokeAndWait(() -> {});
    }
}

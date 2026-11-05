/**
 * Tầng Thu thập &amp; Bóc tách Tham số từ lịch sử duyệt web (Proxy HTTP History).
 * Bao gồm {@link ptassistant.collector.HistoryCollector} (cơ chế lọc 3 phễu, loại bỏ tệp tĩnh,
 * khử trùng lặp cấu trúc Endpoint) và {@link ptassistant.collector.ParamExtractor}
 * (bóc tách tham số {@code URL Query} và {@code POST Body x-www-form-urlencoded}).
 */
package ptassistant.collector;

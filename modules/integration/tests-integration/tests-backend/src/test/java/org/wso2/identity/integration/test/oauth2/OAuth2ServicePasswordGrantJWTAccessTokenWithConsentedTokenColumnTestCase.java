package org.wso2.identity.integration.test.oauth2;

import com.nimbusds.oauth2.sdk.AuthorizationGrant;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.RefreshTokenGrant;
import com.nimbusds.oauth2.sdk.ResourceOwnerPasswordCredentialsGrant;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenErrorResponse;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.TokenResponse;
import com.nimbusds.oauth2.sdk.auth.ClientAuthentication;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser;
import com.nimbusds.openid.connect.sdk.token.OIDCTokens;
import net.minidev.json.JSONObject;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.http.HttpResponse;
import org.apache.http.client.HttpClient;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.BasicCookieStore;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.util.EntityUtils;
import org.json.JSONException;
import org.json.simple.JSONValue;
import org.testng.Assert;
import org.testng.annotations.AfterClass;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;
import org.wso2.carbon.automation.engine.context.TestUserMode;
import org.wso2.carbon.automation.test.utils.dbutils.H2DataBaseManager;
import org.wso2.carbon.identity.claim.metadata.mgt.stub.dto.ExternalClaimDTO;
import org.wso2.carbon.identity.oauth.stub.dto.OAuthConsumerAppDTO;
import org.wso2.carbon.identity.user.profile.stub.UserProfileMgtServiceUserProfileExceptionException;
import org.wso2.carbon.identity.user.profile.stub.types.UserFieldDTO;
import org.wso2.carbon.identity.user.profile.stub.types.UserProfileDTO;
import org.wso2.carbon.integration.common.admin.client.UserManagementClient;
import org.wso2.carbon.integration.common.utils.mgt.ServerConfigurationManager;
import org.wso2.carbon.user.mgt.stub.UserAdminUserAdminException;
import org.wso2.identity.integration.common.clients.Idp.IdentityProviderMgtServiceClient;
import org.wso2.identity.integration.common.clients.UserProfileMgtServiceClient;
import org.wso2.identity.integration.common.clients.claim.metadata.mgt.ClaimMetadataManagementServiceClient;
import org.wso2.identity.integration.common.clients.oauth.OauthAdminClient;
import org.wso2.identity.integration.test.util.Utils;
import org.wso2.identity.integration.test.utils.OAuth2Constant;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URISyntaxException;
import java.rmi.RemoteException;
import java.sql.SQLException;

public class OAuth2ServicePasswordGrantJWTAccessTokenWithConsentedTokenColumnTestCase extends OAuth2ServiceAbstractIntegrationTest {

    protected Log log = LogFactory.getLog(getClass());
    private ServerConfigurationManager serverConfigurationManager;
    private UserManagementClient userManagementClient;
    private UserProfileMgtServiceClient userProfileMgtServiceClient;
    private HttpClient client;
    private final String JWT_USER = "jwtUser";

    private final String COUNTRY_CLAIM_VALUE = "USA";
    private final String COUNTRY_OIDC_CLAIM = "country";
    private final String EMAIL_OIDC_CLAIM = "email";
    private final String EMAIL_CLAIM_VALUE = "email@email.com";
    private final String GIVEN_NAME_OIDC_CLAIM = "given_name";
    private static final String GIVEN_NAME_CLAIM_VALUE = "TestName";
    private String refreshToken;
    private String accessToken;

    @BeforeClass
    public void setup() throws Exception {

        super.init(TestUserMode.SUPER_TENANT_ADMIN);
        changeISConfiguration();
        super.init(TestUserMode.SUPER_TENANT_ADMIN);
        OAuthConsumerAppDTO appDto = createApplication(createApplicationWithJWTGrantType());
        consumerKey = appDto.getOauthConsumerKey();
        consumerSecret = appDto.getOauthConsumerSecret();
        userManagementClient = new UserManagementClient(backendURL, sessionCookie);
        userProfileMgtServiceClient = new UserProfileMgtServiceClient(backendURL, sessionCookie);
        addNewUserWithClaims();
        UpdateApplicationClaimConfig();
        client = HttpClientBuilder.create()
                .setDefaultCookieStore(new BasicCookieStore())
                .build();
        setSystemproperties();
    }

    @AfterClass(alwaysRun = true)
    public void atEnd() throws Exception {

        deleteApplication();
        removeOAuthApplicationData();
        resetISConfiguration();
        deleteConsentedTokenColumn();
        serverConfigurationManager.restartForcefully();
    }

    @Test(description = "This test case tests the JWT access token generation using password grant type.")
    public void testPasswordGrantBasedAccessTokenGeneration()
            throws IOException, URISyntaxException, ParseException, java.text.ParseException, JSONException {

        Secret password = new Secret(JWT_USER);
        AuthorizationGrant passwordGrant = new ResourceOwnerPasswordCredentialsGrant(JWT_USER, password);
        ClientID clientID = new ClientID(consumerKey);
        Secret clientSecret = new Secret(consumerSecret);
        ClientAuthentication clientAuth = new ClientSecretBasic(clientID, clientSecret);
        URI tokenEndpoint = new URI(OAuth2Constant.ACCESS_TOKEN_ENDPOINT);
        TokenRequest request = new TokenRequest(tokenEndpoint, clientAuth, passwordGrant,
                new Scope(OAuth2Constant.OAUTH2_SCOPE_OPENID));

        HTTPResponse tokenHTTPResp = request.toHTTPRequest().send();
        Assert.assertNotNull(tokenHTTPResp, "JWT access token http response is null.");

        TokenResponse tokenResponse = OIDCTokenResponseParser.parse(tokenHTTPResp);
        Assert.assertNotNull(tokenResponse, "Token response of JWT access token response is null.");
        Assert.assertFalse(tokenResponse instanceof TokenErrorResponse, "JWT access token response contains" +
                " errors.");

        OIDCTokenResponse oidcTokenResponse = (OIDCTokenResponse) tokenResponse;
        OIDCTokens oidcTokens = oidcTokenResponse.getOIDCTokens();
        Assert.assertNotNull(oidcTokens, "OIDC Tokens object is null in JWT token");

        accessToken = oidcTokens.getAccessToken().getValue();
        validateUserClaims(oidcTokens, accessToken);
        refreshToken = oidcTokens.getRefreshToken().getValue();

    }

    @Test(description = "This test case tests refresh token flow of JWTBearerGrant.",
            dependsOnMethods = "testPasswordGrantBasedAccessTokenGeneration")
    public void testRefreshTokenFlow() throws Exception {
        for (int i = 0; i < 3; i++) { // Test the refresh token flow for 3 times.
            AuthorizationGrant refreshGrant = new RefreshTokenGrant(new RefreshToken(refreshToken));
            OIDCTokens oidcTokens = makeTokenRequest(refreshGrant);
            accessToken = oidcTokens.getAccessToken().getValue();
            validateUserClaims(oidcTokens, accessToken);
            refreshToken = oidcTokens.getRefreshToken().getValue(); // Get the new refresh token.
        }
    }

    private void validateUserClaims(OIDCTokens oidcTokens, String accessToken) throws JSONException,
            java.text.ParseException {
        // Get the user info from the JWT access token.
        org.json.JSONObject jwtJsonObject = new org.json.JSONObject(new String(Base64.decodeBase64(
                accessToken.split("\\.")[1])));
        String country = jwtJsonObject.get(COUNTRY_OIDC_CLAIM).toString();
        String email = jwtJsonObject.get(EMAIL_OIDC_CLAIM).toString();
        String givenName = jwtJsonObject.get(GIVEN_NAME_OIDC_CLAIM).toString();

        // Check the user info of the JWT access token.
        Assert.assertEquals(COUNTRY_CLAIM_VALUE, country, "Requested user claim (country) is not present" +
                " in the JWT access token.");
        Assert.assertEquals(EMAIL_CLAIM_VALUE, email, "Requested user claim (email) is not present in the " +
                "JWT access token.");
        Assert.assertEquals(GIVEN_NAME_CLAIM_VALUE, givenName, "Requested user claim (given_name) is not" +
                " present in the JWT access token.");

        // Check the user info of the ID token.
        Assert.assertEquals(oidcTokens.getIDToken().getJWTClaimsSet().getClaim(COUNTRY_OIDC_CLAIM), COUNTRY_CLAIM_VALUE,
                "Requested user claims is not returned back with the ID token.");
        Assert.assertEquals(oidcTokens.getIDToken().getJWTClaimsSet().getClaim(EMAIL_OIDC_CLAIM), EMAIL_CLAIM_VALUE,
                        "Requested user claims is not returned back with the ID token.");
        Assert.assertEquals(oidcTokens.getIDToken().getJWTClaimsSet().getClaim(GIVEN_NAME_OIDC_CLAIM),
                GIVEN_NAME_CLAIM_VALUE, "Requested user claims is not returned back with the ID token.");
    }

    @Test(groups = "wso2.is", description = "Validate the user claim values",
            dependsOnMethods = "testPasswordGrantBasedAccessTokenGeneration")
    public void testClaims() throws Exception {
        HttpGet request = new HttpGet(OAuth2Constant.USER_INFO_ENDPOINT);

        request.setHeader("User-Agent", OAuth2Constant.USER_AGENT);
        request.setHeader("Authorization", "Bearer " + accessToken);
        request.setHeader("Content-Type", "application/x-www-form-urlencoded;charset=UTF-8");

        HttpResponse response = client.execute(request);
        BufferedReader rd = new BufferedReader(new InputStreamReader(response.getEntity().getContent()));

        Object obj = JSONValue.parse(rd);

        String country = ((org.json.simple.JSONObject) obj).get(COUNTRY_OIDC_CLAIM).toString();
        String email = ((org.json.simple.JSONObject) obj).get(EMAIL_OIDC_CLAIM).toString();
        String givenName = ((org.json.simple.JSONObject) obj).get(GIVEN_NAME_OIDC_CLAIM).toString();

        EntityUtils.consume(response.getEntity());
        Assert.assertEquals(COUNTRY_CLAIM_VALUE, country, "Incorrect country claim value");
        Assert.assertEquals(GIVEN_NAME_CLAIM_VALUE, givenName, "Incorrect given name claim value");
        Assert.assertEquals(EMAIL_CLAIM_VALUE, email, "Incorrect email claim value");

    }


    /**
     * To make a token request with specified grant.
     *
     * @param authorizationGrant Relevant authorization grant.
     * @return OIDC tokens coming from request.
     * @throws URISyntaxException URI Syntax Exception.
     * @throws IOException        IO Exception.
     * @throws ParseException     Parse Exception.
     */
    private OIDCTokens makeTokenRequest(AuthorizationGrant authorizationGrant)
            throws URISyntaxException, IOException, ParseException {

        ClientID clientID = new ClientID(consumerKey);
        Secret clientSecret = new Secret(consumerSecret);
        ClientAuthentication clientAuth = new ClientSecretBasic(clientID, clientSecret);
        URI tokenEndpoint = new URI(OAuth2Constant.ACCESS_TOKEN_ENDPOINT);
        TokenRequest request = new TokenRequest(tokenEndpoint, clientAuth, authorizationGrant,
                new Scope(OAuth2Constant.OAUTH2_SCOPE_OPENID));

        HTTPResponse tokenHTTPResp = request.toHTTPRequest().send();
        Assert.assertNotNull(tokenHTTPResp, "JWT access token http response is null.");

        TokenResponse tokenResponse = OIDCTokenResponseParser.parse(tokenHTTPResp);
        Assert.assertNotNull(tokenResponse, "Token response of JWT access token response is null.");

        Assert.assertFalse(tokenResponse instanceof TokenErrorResponse, "JWT access token response " +
                "contains errors.");

        OIDCTokenResponse oidcTokenResponse = (OIDCTokenResponse) tokenResponse;
        net.minidev.json.JSONObject jsonObject = ((OIDCTokenResponse) tokenResponse).toJSONObject();
        refreshToken = String.valueOf(jsonObject.get("refresh_token"));
        OIDCTokens oidcTokens = oidcTokenResponse.getOIDCTokens();
        Assert.assertNotNull(oidcTokens, "OIDC Tokens object is null in JWT token");
        return oidcTokens;
    }


    private void resetISConfiguration() throws Exception {

        log.info("Replacing identity.xml with default configurations");
        serverConfigurationManager.restoreToLastConfiguration(false);
    }


    private OAuthConsumerAppDTO createApplicationWithJWTGrantType() {

        OAuthConsumerAppDTO appDTO = new OAuthConsumerAppDTO();
        appDTO.setApplicationName(OAuth2Constant.OAUTH_APPLICATION_NAME);
        appDTO.setCallbackUrl(OAuth2Constant.CALLBACK_URL);
        appDTO.setOAuthVersion(OAuth2Constant.OAUTH_VERSION_2);
        appDTO.setIdTokenExpiryTime(3600);
        appDTO.setGrantTypes("authorization_code implicit password client_credentials refresh_token "
                + "urn:ietf:params:oauth:grant-type:saml2-bearer iwa:ntlm urn:ietf:params:oauth:grant-type:jwt-bearer");
        appDTO.setTokenType("JWT");
        return appDTO;
    }


    private void changeISConfiguration() throws Exception {

        serverConfigurationManager = new ServerConfigurationManager(isServer);
        addConsentedTokenColumn();
        serverConfigurationManager.restartGracefully();
    }


    private void addNewUserWithClaims()
            throws RemoteException, UserAdminUserAdminException, UserProfileMgtServiceUserProfileExceptionException {

        String profileName = "default";
        String adminRoleName = "admin";

        userManagementClient.addUser(JWT_USER, JWT_USER, new String[]{adminRoleName}, profileName);
        UserProfileDTO profile = new UserProfileDTO();
        profile.setProfileName(profileName);
        UserFieldDTO country = new UserFieldDTO();
        String COUNTRY_LOCAL_CLAIM_URI = "http://wso2.org/claims/country";
        country.setClaimUri(COUNTRY_LOCAL_CLAIM_URI);
        country.setFieldValue(COUNTRY_CLAIM_VALUE);
        UserFieldDTO givenName = new UserFieldDTO();
        String GIVE_NAME_LOCAL_CLAIM_URI = "http://wso2.org/claims/givenname";
        givenName.setClaimUri(GIVE_NAME_LOCAL_CLAIM_URI);
        givenName.setFieldValue(GIVEN_NAME_CLAIM_VALUE);
        UserFieldDTO email = new UserFieldDTO();
        String EMAIL_LOCAL_CLAIM_URI = "http://wso2.org/claims/emailaddress";
        email.setClaimUri(EMAIL_LOCAL_CLAIM_URI);
        email.setFieldValue(EMAIL_CLAIM_VALUE);
        UserFieldDTO[] fields = new UserFieldDTO[3];
        fields[0] = country;
        fields[1] = givenName;
        fields[2] = email;
        profile.setFieldValues(fields);
        userProfileMgtServiceClient.setUserProfile(JWT_USER, profile);
    }

    private void addConsentedTokenColumn() throws Exception {
        log.info("Trying to add the consented token column to the IDN_OAUTH2_ACCESS_TOKEN table.");
        int i =0;
        while (true) {
            if (i == 10) {
                throw new Exception("Unable to connect to the H2 Database.");
            }
            i++;
            try {
                H2DataBaseManager dbmanager = new H2DataBaseManager("jdbc:h2:"
                        + ServerConfigurationManager.getCarbonHome() + "/repository/database/WSO2IDENTITY_DB;" +
                        "DB_CLOSE_ON_EXIT=FALSE;AUTO_SERVER=TRUE", "wso2carbon", "wso2carbon");
                log.info("Connected to the H2 Database.");
                dbmanager.executeUpdate("ALTER TABLE IDN_OAUTH2_ACCESS_TOKEN add CONSENTED_TOKEN VARCHAR(6);");
                dbmanager.disconnect();
                log.info("Added the consented token column to the IDN_OAUTH2_ACCESS_TOKEN table.");
                break;
            } catch (SQLException e) {
                log.warn("Unable to connect to the H2 database. Reconnecting.");
                Thread.sleep(10000);
            }
        }
    }

    private void deleteConsentedTokenColumn() throws Exception {
        log.info("Trying to delete the consented token column from the IDN_OAUTH2_ACCESS_TOKEN table.");
        int i =0;
        while (true) {
            if (i == 10) {
                throw new Exception("Unable to connect to the H2 Database.");
            }
            i++;
            try {
                H2DataBaseManager dbManager = new H2DataBaseManager("jdbc:h2:"
                        + ServerConfigurationManager.getCarbonHome() + "/repository/database/WSO2IDENTITY_DB;" +
                        "DB_CLOSE_ON_EXIT=FALSE;AUTO_SERVER=TRUE",
                        "wso2carbon", "wso2carbon");
                log.info("Connected to the H2 Database.");
                dbManager.executeUpdate("ALTER TABLE IDN_OAUTH2_ACCESS_TOKEN DROP CONSENTED_TOKEN;");
                dbManager.disconnect();
                log.info("Deleted the consented token column from the IDN_OAUTH2_ACCESS_TOKEN table.");
                break;
            } catch (SQLException e) {
                log.warn("Unable to connect to the H2 database. Reconnecting.");
                Thread.sleep(10000);
            }
        }
    }



}

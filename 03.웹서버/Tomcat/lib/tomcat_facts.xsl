<?xml version='1.0' encoding='utf-8'?>
<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:saxon="http://icl.com/saxon" version="1.0">
  <xsl:output method="text" encoding="UTF-8" />
  <xsl:param name="mode" />
  <!-- 저장값과 계정별 분류는 변환 내부에서만 사용한다. -->
  <xsl:template name="storage-counts" xmlns:str="http://exslt.org/strings">
    <xsl:variable name="roles" select="',manager,manager-gui,manager-script,manager-jmx,manager-status,admin,admin-gui,admin-script,'"/>
    <xsl:variable name="groups" select="/*/*[local-name()='group' and namespace-uri()=namespace-uri(/*)]
        [str:tokenize(@roles,',')[contains($roles,concat(',',normalize-space(.),','))]]"/>
    <xsl:variable name="flags">
      <xsl:for-each select="/*/*[local-name()='user' and namespace-uri()=namespace-uri(/*) and string(@password)]">
        <xsl:variable name="memberships" select="str:tokenize(@groups,',')"/>
        <xsl:variable name="inherited">
          <xsl:for-each select="$memberships">
            <xsl:variable name="member" select="normalize-space(.)"/>
            <xsl:if test="$groups[normalize-space((@groupname[string(.)] | @name[not(string(../@groupname))])[1])=$member]">Y</xsl:if>
          </xsl:for-each>
        </xsl:variable>
        <xsl:if test="string($inherited) or str:tokenize(@roles,',')[contains($roles,concat(',',normalize-space(.),','))]">
          <xsl:variable name="n" select="string-length(@password)"/>
          <xsl:variable name="rest" select="substring-after(@password,'$')"/>
          <xsl:variable name="rounds" select="substring-before($rest,'$')"/>
          <xsl:variable name="digest" select="substring-after($rest,'$')"/>
          <xsl:choose>
            <xsl:when test="(($n=32 or $n=40 or $n=64 or $n=96 or $n=128) and not(translate(@password,'0123456789abcdefABCDEF','')))
                or (substring-before(@password,'$') and $rounds and not(translate($rounds,'0123456789','')) and $digest and not(contains($digest,'$')))">H</xsl:when>
            <xsl:otherwise>O<xsl:if test="$n &lt; 8">S</xsl:if></xsl:otherwise>
          </xsl:choose>
        </xsl:if>
      </xsl:for-each>
    </xsl:variable>
    <xsl:value-of select="concat('STORAGE','&#9;',string-length(translate($flags,'OS','')),'&#9;',string-length(translate($flags,'HS','')),'&#9;',string-length(translate($flags,'HO','')),'&#10;')"/>
  </xsl:template>
  <xsl:template name="line">
    <xsl:choose>
      <xsl:when test="function-available('saxon:line-number')"><xsl:value-of select="saxon:line-number()"/></xsl:when>
      <xsl:otherwise>?</xsl:otherwise>
    </xsl:choose>
  </xsl:template>
  <xsl:template name="note-path">
    <xsl:param name="path"/>
    <xsl:choose>
      <xsl:when test="not($path)">미지정</xsl:when>
      <xsl:when test="contains($path,'@') or contains($path,'?') or contains($path,'://')">생략</xsl:when>
      <xsl:otherwise><xsl:value-of select="$path"/></xsl:otherwise>
    </xsl:choose>
  </xsl:template>
  <xsl:template match="/">
    <xsl:if test="//*[@*[contains(., '&#10;') or contains(., '&#13;') or contains(., '&#9;')]]">
      <xsl:message terminate="yes">Unsupported control character in XML attribute</xsl:message>
    </xsl:if>
    <xsl:text>ROOT</xsl:text>
    <xsl:text>&#9;</xsl:text>
    <xsl:value-of select="local-name(/*)" />
    <xsl:text>&#9;</xsl:text>
    <xsl:value-of select="namespace-uri(/*)" />
    <xsl:text>&#10;</xsl:text>
    <xsl:choose>
      <xsl:when test="$mode='post-note' and /Server">
        <xsl:for-each select="/Server/Service/Connector">
          <xsl:text>Connector </xsl:text><xsl:call-template name="line"/><xsl:text>행 maxPostSize </xsl:text>
          <xsl:choose>
            <xsl:when test="not(@maxPostSize)">명시 설정 없음</xsl:when>
            <xsl:when test="string(number(@maxPostSize))!='NaN'"><xsl:value-of select="@maxPostSize"/></xsl:when>
            <xsl:otherwise>확인 불가</xsl:otherwise>
          </xsl:choose><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='multipart-note' and local-name(/*)='web-app'">
        <xsl:for-each select="/*/*[local-name()='servlet']/*[local-name()='multipart-config']">
          <xsl:text>multipart-config </xsl:text><xsl:call-template name="line"/><xsl:text>행&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='base-note' and (/Server or /Context)">
        <xsl:for-each select="//Context[@path]">
          <xsl:text>Context </xsl:text><xsl:call-template name="line"/><xsl:text>행 path=</xsl:text>
          <xsl:call-template name="note-path"><xsl:with-param name="path" select="@path"/></xsl:call-template>
          <xsl:text> docBase=</xsl:text>
          <xsl:call-template name="note-path"><xsl:with-param name="path" select="@docBase"/></xsl:call-template>
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='upload-note' and /Context">
        <xsl:for-each select="/Context/@* | /Context/Parameter/@value | /Context/Environment/@value">
          <xsl:variable name="key" select="translate(../@name,'ABCDEFGHIJKLMNOPQRSTUVWXYZ_-','abcdefghijklmnopqrstuvwxyz')"/>
          <xsl:variable name="attr" select="translate(local-name(),'ABCDEFGHIJKLMNOPQRSTUVWXYZ_-','abcdefghijklmnopqrstuvwxyz')"/>
          <xsl:if test="$attr='uploaddir' or $attr='uploadpath' or $attr='uploadlocation' or ($attr='value' and ($key='uploaddir' or $key='uploadpath' or $key='uploadlocation'))">
            <xsl:text>업로드 경로 </xsl:text><xsl:call-template name="note-path"><xsl:with-param name="path" select="."/></xsl:call-template><xsl:text>&#10;</xsl:text>
          </xsl:if>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='inventory'">
        <xsl:for-each select="//Valve[contains(@className,'AccessLogValve')]">
          <xsl:text>ACCESS&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',@directory,'&#10;')"/>
        </xsl:for-each>
        <xsl:for-each select="/Server/Service/Engine/Host">
          <xsl:text>BASE&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',../@name,'&#9;v',@name,'&#9;v',@appBase,'&#9;v',@xmlBase,'&#9;',boolean(@deployIgnore or @deployOnStartup='false' or @deployXML='false' or @legacyAppBase),'&#10;')"/>
        </xsl:for-each>
        <!-- true: another file can take the place of the application's web.xml. Tomcat reads these
             elements in any namespace. -->
        <xsl:for-each select="//*[local-name()='Context']">
          <xsl:text>DEPLOYMENT&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',ancestor::Host/@name,'&#9;v',@path,'&#9;v',@docBase,'&#9;',boolean(@altDDName or @defaultWebXml or @configFile or *[local-name()='Resources'][@className and @className!='org.apache.catalina.webresources.StandardRoot' and @className!='org.apache.catalina.webresources.ExtractingRoot'] or *[local-name()='Resources']/*[local-name()='PreResources' or local-name()='JarResources' or local-name()='PostResources'][starts-with('/WEB-INF/web.xml',@webAppMount) or starts-with('/WEB-INF/tomcat-web.xml',@webAppMount) or contains(@webAppMount,'$') or contains(@webAppMount,'..') or contains(@webAppMount,'//')]),'&#10;')"/>
        </xsl:for-each>
        <xsl:for-each select="//*[local-name()='Resources']/*[starts-with(@webAppMount,'/WEB-INF/lib') or starts-with(@webAppMount,'/WEB-INF/classes')]">
          <xsl:text>LIBRARY&#9;</xsl:text><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="//Realm">
          <xsl:text>REALM&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',@className,'&#9;v',@resourceName,'&#9;v',@pathname,'&#10;')"/>
        </xsl:for-each>
        <xsl:for-each select="/Server/GlobalNamingResources/Resource[@type='org.apache.catalina.UserDatabase']">
          <xsl:text>USERS&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',@name,'&#9;v',@pathname,'&#10;')"/>
        </xsl:for-each>
        <xsl:if test="/Server">
          <xsl:value-of select="concat('SCOPE&#9;',count(/Server/Service/Engine),'&#9;',count(//Host//Realm),'&#9;',count(//Realm[@localJndiResource]),'&#10;')"/>
        </xsl:if>
      </xsl:when>
      <xsl:when test="$mode='privileged'">
        <xsl:for-each select="//@privileged[translate(.,'FALSE','false')!='false']">
          <xsl:value-of select="concat('PRIVILEGED&#9;v',.,'&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='manager-app'">
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]/*[local-name()='servlet-class' and starts-with(normalize-space(.),'org.apache.catalina.manager.')]">
          <xsl:value-of select="concat('MANAGER&#9;',normalize-space(.),'&#10;')"/>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='security-constraint']/*[local-name()='auth-constraint']/*[local-name()='role-name']">
          <xsl:value-of select="concat('ROLE&#9;',normalize-space(.),'&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='error-pages'">
        <xsl:for-each select="/*/*[local-name()='error-page']">
          <xsl:text>ERRORPAGE&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',normalize-space(*[local-name()='error-code']),'&#9;v',normalize-space(*[local-name()='exception-type']),'&#9;v',normalize-space(*[local-name()='location']),'&#10;')"/>
        </xsl:for-each>
        <!-- An application can give the name of the default servlet to another program. -->
        <xsl:for-each select="/*/*[local-name()='servlet'][normalize-space(*[local-name()='servlet-name'])='default'][normalize-space(*[local-name()='servlet-class'])!='org.apache.catalina.servlets.DefaultServlet']">
          <xsl:text>SERVLET&#9;</xsl:text><xsl:call-template name="line"/><xsl:text>&#9;v/&#10;</xsl:text>
        </xsl:for-each>
        <!-- URLs that a servlet other than the default one answers. -->
        <xsl:for-each select="/*/*[local-name()='servlet-mapping'][normalize-space(*[local-name()='servlet-name'])!='default']/*[local-name()='url-pattern'] | /*/*[local-name()='jsp-config']/*[local-name()='jsp-property-group']/*[local-name()='url-pattern']">
          <xsl:text>SERVLET&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',normalize-space(.),'&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='server-info'">
        <xsl:for-each select="/Server/Service/Connector[not(contains(@protocol,'AJP'))]">
          <xsl:text>CONNECTOR&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',@port,'&#9;v',@server,'&#9;v',@xpoweredBy,'&#10;')"/>
        </xsl:for-each>
        <xsl:for-each select="//Valve[contains(@className,'ErrorReportValve')]">
          <xsl:text>ERRORVALVE&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',@showServerInfo,'&#9;v',@showReport,'&#9;v&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='connectors'">
        <xsl:value-of select="concat('FRONT&#9;',boolean(//Connector[contains(@protocol,'AJP')] or //Valve[contains(@className,'RemoteIpValve') or contains(@className,'SSLValve')] or //@*[translate(.,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='x-forwarded-proto' or translate(.,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='x-forwarded-ssl' or translate(.,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='front-end-https' or translate(.,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')='x-forwarded-scheme']),'&#9;',count(/Server/Service),'&#10;')"/>
        <xsl:for-each select="/Server/Service/Connector[not(contains(@protocol,'AJP'))]">
          <xsl:text>HTTP&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;v',../@name,'&#9;v',@address,'&#9;v',@port,'&#9;v',@SSLEnabled,'&#9;v',@redirectPort,'&#9;',boolean(@proxyPort or @scheme='https' or @secure='true'),'&#9;',boolean(@keystoreFile or @certificateFile or SSLHostConfig/Certificate),'&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='link-details'">
        <xsl:for-each select="//Context | //Context/Resources">
          <xsl:text>LINKINFO&#9;</xsl:text><xsl:call-template name="line"/>
          <xsl:value-of select="concat('&#9;',local-name(),'&#9;v',@allowLinking,'&#9;v',@aliases,'&#9;',boolean(self::Resources and (* or @className)),'&#10;')"/>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='effective-web'">
        <!-- Tomcat ignores namespaces and elements with a prefix, fills in ${...}, keeps the last of repeated
             elements, skips the text of nested ones and compares names with their inner spaces. The records
             below do not, so report a file that relies on any of these. -->
        <xsl:if test="contains(name(/*),':') or //*[local-name()='servlet' or local-name()='servlet-mapping']/descendant-or-self::*[local-name()='servlet' or local-name()='servlet-mapping' or local-name()='servlet-name' or local-name()='servlet-class' or local-name()='url-pattern'][
            namespace-uri()!=namespace-uri(/*) or contains(name(),':')
            or (local-name()='servlet-name' or local-name()='servlet-class' or local-name()='url-pattern') and *
            or (local-name()='servlet-name' or local-name()='servlet-class') and contains(.,'${')
            or (local-name()='servlet-name' or local-name()='servlet-class' or local-name()='url-pattern') and not(contains(.,normalize-space(.)))
            or count(*[local-name()='servlet-name'])&gt;1 or count(*[local-name()='servlet-class'])&gt;1]">
          <xsl:text>UNSURE&#9;servlet&#10;</xsl:text>
        </xsl:if>
        <xsl:if test="//*[local-name()='filter' or local-name()='filter-mapping']/descendant-or-self::*[local-name()='filter' or local-name()='filter-mapping' or local-name()='filter-name' or local-name()='servlet-name' or local-name()='filter-class' or local-name()='url-pattern'][
            namespace-uri()!=namespace-uri(/*) or contains(name(),':')
            or (local-name()='filter-name' or local-name()='servlet-name' or local-name()='filter-class' or local-name()='url-pattern') and *
            or (local-name()='filter-name' or local-name()='servlet-name' or local-name()='filter-class') and contains(.,'${')
            or (local-name()='filter-name' or local-name()='servlet-name' or local-name()='filter-class' or local-name()='url-pattern') and not(contains(.,normalize-space(.)))
            or count(*[local-name()='filter-name'])&gt;1 or count(*[local-name()='filter-class'])&gt;1]">
          <xsl:text>UNSURE&#9;filter&#10;</xsl:text>
        </xsl:if>
        <xsl:if test="//*[local-name()='servlet']//*[local-name()='init-param' or local-name()='param-name' or local-name()='param-value'][
            namespace-uri()!=namespace-uri(/*) or contains(name(),':')
            or (local-name()='param-name' or local-name()='param-value') and *
            or local-name()='param-name' and contains(.,'${')
            or count(*[local-name()='param-name'])&gt;1 or count(*[local-name()='param-value'])&gt;1]">
          <xsl:text>UNSURE&#9;param&#10;</xsl:text>
        </xsl:if>
        <xsl:for-each select="/*/*[namespace-uri()=namespace-uri(/*) and not(contains(name(),':')) and (local-name()='servlet' or local-name()='filter' or local-name()='servlet-mapping' or local-name()='filter-mapping')]">
          <xsl:variable name="kind" select="substring-before(concat(local-name(),'-'),'-')"/>
          <xsl:variable name="name" select="normalize-space(*[local-name()=concat($kind,'-name') and namespace-uri()=namespace-uri(/*)])"/>
          <xsl:choose>
            <xsl:when test="contains(local-name(),'-mapping')">
              <xsl:for-each select="*[namespace-uri()=namespace-uri(/*) and (local-name()='url-pattern' or ($kind='filter' and local-name()='servlet-name'))]">
                <xsl:text>USE&#9;</xsl:text><xsl:call-template name="line"/>
                <xsl:value-of select="concat('&#9;',$kind,'&#9;',$name,'&#9;',normalize-space(.),'&#10;')"/>
              </xsl:for-each>
            </xsl:when>
            <xsl:otherwise>
              <xsl:text>DEF&#9;</xsl:text><xsl:call-template name="line"/>
              <xsl:value-of select="concat('&#9;',$kind,'&#9;',$name,'&#9;',normalize-space(*[local-name()=concat($kind,'-class') and namespace-uri()=namespace-uri(/*)]),'&#10;')"/>
              <xsl:for-each select="*[local-name()='init-param' and namespace-uri()=namespace-uri(/*) and not(contains(name(),':'))][normalize-space(*[local-name()='param-name' and not(contains(name(),':'))][last()])='listings']">
                <xsl:text>LISTING&#9;</xsl:text><xsl:call-template name="line"/>
                <xsl:value-of select="concat('&#9;',$kind,'&#9;',$name,'&#9;',normalize-space(*[local-name()='param-value' and not(contains(name(),':'))][last()]),'&#10;')"/>
              </xsl:for-each>
            </xsl:otherwise>
          </xsl:choose>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='security-constraint' and namespace-uri()=namespace-uri(/*)]">
          <xsl:variable name="transport" select="normalize-space(*[local-name()='user-data-constraint']/*[local-name()='transport-guarantee'])"/>
          <xsl:for-each select="*[local-name()='web-resource-collection']/*[local-name()='url-pattern']">
            <xsl:text>TRANSPORT&#9;</xsl:text><xsl:call-template name="line"/>
            <xsl:value-of select="concat('&#9;',normalize-space(.),'&#9;',$transport,'&#9;',boolean(../*[starts-with(local-name(),'http-method')]),'&#10;')"/>
          </xsl:for-each>
        </xsl:for-each>
      </xsl:when>
      <xsl:when xmlns:str="http://exslt.org/strings" test="$mode='storage' and function-available('str:tokenize')">
        <xsl:call-template name="storage-counts"/>
      </xsl:when>
      <xsl:when test="$mode='users' or $mode='passwords' or $mode='user-candidates'">
        <xsl:for-each select="/*/*[local-name()='group' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>GROUP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space((@groupname[string(.)] | @name[not(string(../@groupname))])[1])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@roles)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='user' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>USER</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:variable name="login" select="translate(string((@username[string(.)] | @name[not(string(../@username))])[1]),'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz')" />
          <xsl:choose>
            <xsl:when test="$mode='user-candidates'"><xsl:value-of select="$login" /></xsl:when>
            <xsl:when test="$mode='passwords'"><xsl:value-of select="normalize-space((@username[string(.)] | @name[not(string(../@username))])[1])" /></xsl:when>
            <xsl:otherwise><xsl:value-of select="$login='admin' or $login='tomcat' or $login='root'" /></xsl:otherwise>
          </xsl:choose>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="boolean(string(@password))" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@roles)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(@groups)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='handlers'">
        <xsl:for-each select="//Realm/CredentialHandler">
          <xsl:text>HANDLER</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="@className" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="translate(@algorithm,&quot;abcdefghijklmnopqrstuvwxyz&quot;,&quot;ABCDEFGHIJKLMNOPQRSTUVWXYZ&quot;)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='links'">
        <xsl:text>LINK</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context/Resources[translate(@allowLinking,'TRUE','true')='true'])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[@aliases])+count(//Context/Resources[* or (@allowLinking and not(translate(@allowLinking,'TRUEFALS','truefals')='true' or translate(@allowLinking,'TRUEFALS','truefals')='false'))])" />
        <xsl:text>&#10;</xsl:text>
        <!-- Tomcat 7 reads allowLinking from Context: enabled, unrecognised, all without aliases. -->
        <xsl:text>CTX&#9;</xsl:text>
        <xsl:value-of select="count(//Context[translate(@allowLinking,'TRUE','true')='true'])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[not(@aliases)][@allowLinking and not(translate(@allowLinking,'TRUEFALS','truefals')='true' or translate(@allowLinking,'TRUEFALS','truefals')='false')])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[@allowLinking and not(@aliases)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='datasources'">
        <xsl:text>JDBC</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="boolean(//*[local-name()='Resource' or local-name()='ResourceLink' or local-name()='resource-ref'][@type='javax.sql.DataSource' or starts-with(@name,'jdbc/') or *[local-name()='res-type' and normalize-space(.)='javax.sql.DataSource']])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>DBRES&#9;</xsl:text>
        <xsl:value-of select="count(//Resource[@type='javax.sql.DataSource' or starts-with(@name,'jdbc/')])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='ldap'">
        <xsl:for-each select="//Realm[@className='JNDIRealm' or substring(@className,string-length(@className)-9)='.JNDIRealm']">
          <xsl:variable name="digest" select="normalize-space(@digest)"/>
          <xsl:if test="not(CredentialHandler)"><xsl:value-of select="concat('LDAPINFO&#9;',$digest,'&#9;&#9;')"/><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text></xsl:if>
          <xsl:for-each select=".//CredentialHandler">
            <xsl:value-of select="concat('LDAPINFO&#9;',$digest,'&#9;',normalize-space(@algorithm),'&#9;')"/><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
        <xsl:text>OBS</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[@className='JNDIRealm' or substring(@className,string-length(@className)-9)='.JNDIRealm'])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>LINK&#9;0&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[contains(@className,'JAASRealm')])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>DIGEST&#9;</xsl:text>
        <xsl:value-of select="count(//Realm[contains(@className,'JNDIRealm')][string(@userPassword) and not(CredentialHandler) and (translate(@digest,'mdsha','MDSHA')='MD5' or translate(@digest,'mdsha','MDSHA')='SHA' or translate(@digest,'mdsha','MDSHA')='SHA-1')])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='contexts'">
        <xsl:for-each select="//Context[string(@docBase) or string(@path)]">
          <xsl:value-of select="concat('CONTEXTINFO&#9;',normalize-space(ancestor::Host/@name),'&#9;',normalize-space(@path),'&#9;')"/><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:text>OBS</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(//Context[string(@docBase) or string(@path)])" />
        <xsl:text>&#10;</xsl:text>
        <xsl:text>LINK&#9;0&#9;</xsl:text>
        <xsl:value-of select="count(//Context[string(@aliases)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='proxy'">
        <xsl:for-each select="/Server/Service/Connector[string(@proxyName) or string(@proxyPort)]">
          <xsl:value-of select="concat('PROXYINFO&#9;',normalize-space(../@name),'&#9;',normalize-space(@port),'&#9;',normalize-space(@proxyName),'&#9;',normalize-space(@proxyPort),'&#9;')"/><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:text>PROXY</xsl:text>
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector)" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector[string(@proxyName) or string(@proxyPort)])" />
        <xsl:text>&#10;</xsl:text>
      </xsl:when>
      <xsl:when test="$mode='limits'">
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]/*[local-name()='multipart-config' and namespace-uri()=namespace-uri(/*)]">
          <xsl:value-of select="concat('LIMITINFO&#9;',normalize-space(../*[local-name()='servlet-name']),'&#10;')"/>
          <xsl:text>LIMIT</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-file-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="count(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='max-request-size' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='listings' or $mode='cgi' or $mode='mappings' or $mode='ssi'">
        <xsl:if test="$mode='cgi' or $mode='mappings'">
          <xsl:for-each select="/*/*[namespace-uri()=namespace-uri(/*) and (local-name()='servlet-mapping' or local-name()='filter-mapping')]">
            <xsl:variable name="kind" select="substring-before(local-name(),'-mapping')"/>
            <xsl:variable name="name" select="normalize-space(*[namespace-uri()=namespace-uri(/*) and local-name()=concat($kind,'-name')])"/>
            <xsl:for-each select="*[namespace-uri()=namespace-uri(/*) and local-name()='url-pattern']">
              <xsl:value-of select="concat('URL&#9;',$kind,'&#9;',$name,'&#9;',normalize-space(.),'&#9;')"/><xsl:call-template name="line"/><xsl:text>&#10;</xsl:text>
            </xsl:for-each>
          </xsl:for-each>
        </xsl:if>
        <xsl:for-each select="/*/*[local-name()='servlet' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>COMP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'servlet'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-class' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
          <xsl:for-each select="*[local-name()='init-param' and namespace-uri()=namespace-uri(/*)][normalize-space(*[local-name()='param-name' and namespace-uri()=namespace-uri(/*)])=&quot;listings&quot;]">
            <xsl:text>LIST</xsl:text>
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="normalize-space(../*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="normalize-space(*[local-name()='param-value' and namespace-uri()=namespace-uri(/*)])" />
            <xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='servlet-mapping' and namespace-uri()=namespace-uri(/*)][*[local-name()='url-pattern' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;]]">
          <xsl:text>MAP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'servlet'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='filter' and namespace-uri()=namespace-uri(/*)]">
          <xsl:text>COMP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'filter'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-class' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
        <xsl:for-each select="/*/*[local-name()='filter-mapping' and namespace-uri()=namespace-uri(/*)][*[local-name()='url-pattern' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;] or *[local-name()='servlet-name' and namespace-uri()=namespace-uri(/*)][normalize-space(.) != &quot;&quot;]]">
          <xsl:text>MAP</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="'filter'" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="normalize-space(*[local-name()='filter-name' and namespace-uri()=namespace-uri(/*)])" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='hosts'">
        <xsl:for-each select="/Server/Service/Engine/Host">
          <xsl:text>HOST</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@appBase)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@xmlBase)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',../@name)" />
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@name)" />
          <xsl:text>&#10;</xsl:text>
          <xsl:for-each select="Context[@docBase]">
            <xsl:text>DEPLOY</xsl:text>
            <xsl:text>&#9;</xsl:text>
            <xsl:value-of select="concat('v',@docBase)" />
            <xsl:text>&#10;</xsl:text>
          </xsl:for-each>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='endpoints'">
        <xsl:text>COUNT&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Connector[not(contains(@protocol,'AJP'))])" />
        <xsl:text>&#9;</xsl:text>
        <xsl:value-of select="count(/Server/Service/Engine/Host)" />
        <xsl:text>&#10;</xsl:text>
        <xsl:for-each select="//Valve[contains(@className,'AccessLogValve')]">
          <xsl:text>LOGDIR&#9;v</xsl:text>
          <xsl:value-of select="@directory" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
      <xsl:when test="$mode='host-context'">
        <xsl:for-each select="/Context[@docBase]">
          <xsl:text>DEPLOY</xsl:text>
          <xsl:text>&#9;</xsl:text>
          <xsl:value-of select="concat('v',@docBase)" />
          <xsl:text>&#10;</xsl:text>
        </xsl:for-each>
      </xsl:when>
    </xsl:choose>
  </xsl:template>
</xsl:stylesheet>

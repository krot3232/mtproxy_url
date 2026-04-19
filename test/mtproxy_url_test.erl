-module(mtproxy_url_test).

-compile([export_all, nowarn_export_all]).

-include_lib("eunit/include/eunit.hrl").


%%%-------------------------------------------------------------------
%%% encode tests
%%%-------------------------------------------------------------------

encode_ip_normal_test() ->
    {ok,Url} = mtproxy_url:encode(#{
        server => #{type => ip4, value => {8,8,8,8}},
        port => 443,
        secret => #{type => normal, value => <<1:128>>}
    }),
    ?assertMatch(<<"tg://proxy?server=8.8.8.8&port=443&secret=", _/binary>>, Url).

encode_host_test() ->
    {ok,Url} = mtproxy_url:encode(#{
        server => #{type => host, value => <<"example.com">>},
        port => 80,
        secret => #{type => normal, value => <<0:128>>}
    }),
    ?assertMatch(<<"tg://proxy?server=example.com&port=80&secret=", _/binary>>, Url).

encode_fake_tls_test() ->
    {ok,Url} = mtproxy_url:encode(#{
        server => #{type => host, value => <<"example.com">>},
        port => 443,
        secret => #{
            type => fake_tls,
            value => <<0:128>>,
            sni => <<"google.com">>
        }
    }),
    %% ee prefix must exist
    ?assertMatch(<<"tg://proxy?server=example.com&port=443&secret=ee", _/binary>>, Url).

encode_padding_test() ->
    {ok,Url} = mtproxy_url:encode(#{
        server => #{type => ip4, value => {1,1,1,1}},
        port => 443,
        secret => #{type => padding, value => <<0:128>>}
    }),
    %% dd prefix must exist
    ?assertMatch(<<"tg://proxy?server=1.1.1.1&port=443&secret=dd", _/binary>>, Url).

%%%-------------------------------------------------------------------
%%% decode tests
%%%-------------------------------------------------------------------

decode_ip6_test() ->
    Url = <<"tg://proxy?server=1111:1111:1111:1:1111:1111:0:1111&port=443&secret=ee00000000000000000000000000000000696f2e696f">>,
    {ok, Res} = mtproxy_url:decode(Url),
    ?assertEqual(#{type => ip6,value => {4369,4369,4369,1,4369,4369,0,4369}}, maps:get(server, Res)),
    ?assertEqual(443, maps:get(port, Res)),
    ?assertEqual(#{type => fake_tls,value => <<0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0>>,sni => <<"io.io">>}, maps:get(secret, Res)).

decode_ip4_test() ->
    Url = <<"tg://proxy?server=8.8.8.8&port=443&secret=00000000000000000000000000000000">>,
    {ok, Res} = mtproxy_url:decode(Url),
    ?assertEqual(#{type => ip4, value => {8,8,8,8}}, maps:get(server, Res)),
    ?assertEqual(443, maps:get(port, Res)).

decode_host0_test() ->
    Url = <<"tg://proxy?server=example.com&port=80&secret=00000000000000000000000000000000">>,
    {ok, Res} = mtproxy_url:decode(Url),
    ?assertEqual(#{type => host, value => <<"example.com">>}, maps:get(server, Res)).

decode_host1_test() ->
    Url = <<"tg://proxy?server=1.c&port=80&secret=00000000000000000000000000000000">>,
    {ok, Res} = mtproxy_url:decode(Url),
    ?assertEqual(#{type => host, value => <<"1.c">>}, maps:get(server, Res)).


decode_fake_tls_test() ->
    %% ee + 16 bytes + sni
    Secret = <<"ee", "00000000000000000000000000000000", "676f6f676c652e636f6d">>, %% google.com hex
    Url = <<"tg://proxy?server=example.com&port=443&secret=", Secret/binary>>,
    {ok, Res} = mtproxy_url:decode(Url),
    Sec = maps:get(secret, Res),
    ?assertEqual(fake_tls, maps:get(type, Sec)),
    ?assertEqual(<<"google.com">>, maps:get(sni, Sec)).

decode_padding_test() ->
    Secret = <<"dd00000000000000000000000000000000">>,
    Url = <<"tg://proxy?server=1.1.1.1&port=443&secret=", Secret/binary>>,
    {ok, Res} = mtproxy_url:decode(Url),
    Sec = maps:get(secret, Res),
    ?assertEqual(padding, maps:get(type, Sec)).

decode_base64_secret_test() ->
    %% base64 for 16 zero bytes
    Url = <<"tg://proxy?server=1.1.1.1&port=443&secret=AAAAAAAAAAAAAAAAAAAAAA">>,
    {ok, Res} = mtproxy_url:decode(Url),
    Sec = maps:get(secret, Res),
    ?assertEqual(normal, maps:get(type, Sec)).

%%%-------------------------------------------------------------------
%%% roundtrip tests
%%%-------------------------------------------------------------------

roundtrip_ip_test() ->
    Input = #{
        server => #{type => ip4, value => {9,9,9,9}},
        port => 443,
        secret => #{type => normal, value => <<1:128>>}
    },
    {ok,Url} = mtproxy_url:encode(Input),
    {ok, Output} = mtproxy_url:decode(Url),
    ?assertEqual(Input#{}, Output).

roundtrip_host_test() ->
    Input = #{
        server => #{type => host, value => <<"Example.COM">>},
        port => 80,
        secret => #{type => normal, value => <<2:128>>}
    },
    {ok,Url} = mtproxy_url:encode(Input),
    {ok, Output} = mtproxy_url:decode(Url),
    Expected = Input#{
        server := #{type => host, value => <<"example.com">>}
    },
    ?assertEqual(Expected, Output).

%%%-------------------------------------------------------------------
%%% error tests
%%%-------------------------------------------------------------------

invalid_port_test() ->
    Url = <<"tg://proxy?server=1.1.1.1&port=0&secret=00">>,
    ?assertMatch({error, port}, mtproxy_url:decode(Url)).

missing_param_test() ->
    Url = <<"tg://proxy?server=1.1.1.1">>,
    Result = mtproxy_url:decode(Url),
    ?assertMatch({_, _}, Result).

trim_test() ->
    Url = <<"\n tg://proxy?server=1.1.1.1&port=443&secret=00000 000000000000000000000000000 \r">>,
    ?assertMatch({_, _}, mtproxy_url:decode(Url)).